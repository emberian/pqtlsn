import PqTlsnGames.MlKemAlgebra
import PqTlsn.Circuit.Decode
import PqTlsn.Circuit.Arith

/-!
# ML-KEM on additive shares is ML-KEM

The distributed client of `crates/pqtlsn-crypto/src/mlkem.rs` never forms the K-PKE secret. Each
party `i` holds `(s_i, e_i)` and publishes `t̂_i = Â ŝ_i + ê_i` (`keygen_from_shares`); the
encapsulation key is the coefficientwise sum `Σ_i t̂_i` with `ρ` (`combine_public_shares`). On a
ciphertext each party computes `w_i = [v] - NTT⁻¹(ŝ_iᵀ ∘ NTT(u))` (`decaps_share`, with `v` at
party 0 only); the parties round their `w_i` locally and the decode circuit adds the rounded shares
(`PqTlsn.Circuit.Decode`).

Everything is stated about the definitions of `lean/PqTlsn/Spec/MlKem.lean`, the ones checked
against the NIST ACVP vectors:

* `kpkeKeyGen_eq`, `keygen_shares`: the published key is K-PKE.KeyGen's `ek` (Algorithm 13) for
  `s = Σ s_i`, `e = Σ e_i`.
* `kpkeDecryptW_eq`, `decaps_shares_sum`: the parties' values sum, coefficient by coefficient, to
  the `w = v' - NTT⁻¹(ŝᵀ ∘ NTT(u'))` of K-PKE.Decrypt (Algorithm 15, decompression included) for
  `ŝ = Σ ŝ_i`.
* `byteDecode_byteEncode`, `decodePolys_encodePolys`: Algorithms 5 and 6 invert each other, so
  `dk_PKE = ByteEncode_12(ŝ)` decodes to `ŝ`.
* `joint_message`, `joint_key`, `joint_key_honest`: for 2 to 5 parties at the code's rounding
  widths (`decode_rounding_bits`), when `w` is outside the margin of `PqTlsn.LocalRounding` at every
  coefficient, the decode circuit (`PqTlsn.Circuit.Decode`) on the locally rounded shares outputs
  K-PKE.Decrypt's message, the joint key is `decapsNoFo`, and on an honest ciphertext that decrypts
  correctly it is ML-KEM.Decaps's key (re-encryption check included) and Encaps's key.
  `shares_are_mlkem` composes this with key generation.
* `keygen_noise_exact`: the `CBD_2` noise sampled inside the computation (XOR of every party's
  bits, `cbd_shares_coeff` for the additive shares it outputs) has exactly the distribution of
  `SamplePolyCBD_2` on uniform bytes when any one party's bits are uniform, for any number of
  polynomials and parties.

What is not here: the probability that an honest ciphertext leaves the margin (that is a
statement about the noise, `PqTlsnGames.DecodeFailure`), and anything about the garbled
circuits, OT or the proof layers that evaluate the decode circuit.
-/

namespace PqTlsnGames.MlKemShares

open PqTlsn.Spec.MlKem PqTlsnGames.MlKemAlgebra

set_option autoImplicit false

/-! ## Arrays under `polyAdd` -/

theorem co_polyZero (n : Nat) (hn : n < 256) : co polyZero n = 0 := by
  unfold co polyZero
  rw [getElem!_pos _ n hn, Vector.getElem_replicate]
  rfl

theorem polyAdd_comm (f g : Poly) : polyAdd f g = polyAdd g f :=
  poly_ext _ _ fun n hn => by rw [co_polyAdd _ _ _ hn, co_polyAdd _ _ _ hn, add_comm]

theorem polyAdd_assoc (f g h : Poly) : polyAdd (polyAdd f g) h = polyAdd f (polyAdd g h) :=
  poly_ext _ _ fun n hn => by
    rw [co_polyAdd _ _ _ hn, co_polyAdd _ _ _ hn, co_polyAdd _ _ _ hn, co_polyAdd _ _ _ hn, add_assoc]

theorem polyAdd_zero (f : Poly) : polyAdd f polyZero = f :=
  poly_ext _ _ fun n hn => by rw [co_polyAdd _ _ _ hn, co_polyZero _ hn, add_zero]

theorem zero_polyAdd (f : Poly) : polyAdd polyZero f = f := by rw [polyAdd_comm, polyAdd_zero]

theorem polyAdd_add_add_comm (a b c d : Poly) :
    polyAdd (polyAdd a b) (polyAdd c d) = polyAdd (polyAdd a c) (polyAdd b d) :=
  poly_ext _ _ fun n hn => by
    simp only [co_polyAdd _ _ _ hn]
    ring

theorem ntt_zero : ntt polyZero = polyZero := by
  have h : polySub polyZero polyZero = polyZero :=
    poly_ext _ _ fun n hn => by rw [co_polySub _ _ _ hn, co_polyZero _ hn, sub_zero]
  calc ntt polyZero = ntt (polySub polyZero polyZero) := by rw [h]
    _ = polySub (ntt polyZero) (ntt polyZero) := ntt_sub _ _
    _ = polyZero := poly_ext _ _ fun n hn => by rw [co_polySub _ _ _ hn, co_polyZero _ hn, sub_self]

theorem multiplyNtts_add_right (F G G' : Poly) :
    multiplyNtts F (polyAdd G G') = polyAdd (multiplyNtts F G) (multiplyNtts F G') := by
  apply poly_ext
  intro p hp
  obtain ⟨i, t, hi, ht, rfl⟩ := pos_pair p hp
  rw [co_polyAdd _ _ _ hp]
  interval_cases t
  · simp only [Nat.add_zero]
    rw [co_multiplyNtts_lo _ _ i hi, co_multiplyNtts_lo _ _ i hi, co_multiplyNtts_lo _ _ i hi,
      co_polyAdd _ _ _ (by omega), co_polyAdd _ _ _ (by omega)]
    ring
  · rw [co_multiplyNtts_hi _ _ i hi, co_multiplyNtts_hi _ _ i hi, co_multiplyNtts_hi _ _ i hi,
      co_polyAdd _ _ _ (by omega), co_polyAdd _ _ _ (by omega)]
    ring

theorem multiplyNtts_add_left (F F' G : Poly) :
    multiplyNtts (polyAdd F F') G = polyAdd (multiplyNtts F G) (multiplyNtts F' G) := by
  apply poly_ext
  intro p hp
  obtain ⟨i, t, hi, ht, rfl⟩ := pos_pair p hp
  rw [co_polyAdd _ _ _ hp]
  interval_cases t
  · simp only [Nat.add_zero]
    rw [co_multiplyNtts_lo _ _ i hi, co_multiplyNtts_lo _ _ i hi, co_multiplyNtts_lo _ _ i hi,
      co_polyAdd _ _ _ (by omega), co_polyAdd _ _ _ (by omega)]
    ring
  · rw [co_multiplyNtts_hi _ _ i hi, co_multiplyNtts_hi _ _ i hi, co_multiplyNtts_hi _ _ i hi,
      co_polyAdd _ _ _ (by omega), co_polyAdd _ _ _ (by omega)]
    ring

theorem multiplyNtts_zero_right (F : Poly) : multiplyNtts F polyZero = polyZero := by
  apply poly_ext
  intro p hp
  obtain ⟨i, t, hi, ht, rfl⟩ := pos_pair p hp
  rw [co_polyZero _ hp]
  interval_cases t
  · simp only [Nat.add_zero]
    rw [co_multiplyNtts_lo _ _ i hi, co_polyZero _ (by omega), co_polyZero _ (by omega)]
    ring
  · rw [co_multiplyNtts_hi _ _ i hi, co_polyZero _ (by omega), co_polyZero _ (by omega)]
    ring

theorem multiplyNtts_zero_left (G : Poly) : multiplyNtts polyZero G = polyZero := by
  apply poly_ext
  intro p hp
  obtain ⟨i, t, hi, ht, rfl⟩ := pos_pair p hp
  rw [co_polyZero _ hp]
  interval_cases t
  · simp only [Nat.add_zero]
    rw [co_multiplyNtts_lo _ _ i hi, co_polyZero _ (by omega), co_polyZero _ (by omega)]
    ring
  · rw [co_multiplyNtts_hi _ _ i hi, co_polyZero _ (by omega), co_polyZero _ (by omega)]
    ring

/-! ## `dotNtt`, the inner product in `T_q` -/

theorem foldl_polyAdd (l : List Poly) (acc : Poly) :
    l.foldl polyAdd acc = polyAdd acc (l.foldl polyAdd polyZero) := by
  induction l generalizing acc with
  | nil => simp [polyAdd_zero]
  | cons x l ih =>
    simp only [List.foldl_cons]
    rw [ih, ih (polyAdd polyZero x), zero_polyAdd, polyAdd_assoc]

theorem dotNtt_nil_left (b : List Poly) : dotNtt [] b = polyZero := by simp [dotNtt]

theorem dotNtt_nil_right (a : List Poly) : dotNtt a [] = polyZero := by simp [dotNtt]

theorem dotNtt_cons (x y : Poly) (a b : List Poly) :
    dotNtt (x :: a) (y :: b) = polyAdd (multiplyNtts x y) (dotNtt a b) := by
  unfold dotNtt
  simp only [List.zipWith_cons_cons, List.foldl_cons]
  rw [foldl_polyAdd, zero_polyAdd]

theorem dotNtt_add_right : ∀ (a b b' : List Poly), b.length = b'.length →
    dotNtt a (List.zipWith polyAdd b b') = polyAdd (dotNtt a b) (dotNtt a b')
  | [], _, _, _ => by simp only [dotNtt_nil_left, polyAdd_zero]
  | _ :: _, [], [], _ => by simp only [List.zipWith_nil_left, dotNtt_nil_right, polyAdd_zero]
  | _ :: _, [], _ :: _, h => absurd h (by simp)
  | _ :: _, _ :: _, [], h => absurd h (by simp)
  | x :: a, y :: b, y' :: b', h => by
    rw [List.zipWith_cons_cons, dotNtt_cons, dotNtt_cons, dotNtt_cons, multiplyNtts_add_right,
      dotNtt_add_right a b b' (by simpa using h), polyAdd_add_add_comm]

theorem dotNtt_add_left : ∀ (a a' b : List Poly), a.length = a'.length →
    dotNtt (List.zipWith polyAdd a a') b = polyAdd (dotNtt a b) (dotNtt a' b)
  | [], [], _, _ => by simp only [List.zipWith_nil_left, dotNtt_nil_left, polyAdd_zero]
  | [], _ :: _, _, h => absurd h (by simp)
  | _ :: _, [], _, h => absurd h (by simp)
  | _ :: _, _ :: _, [], _ => by simp only [List.zipWith_cons_cons, dotNtt_nil_right, polyAdd_zero]
  | x :: a, x' :: a', y :: b, h => by
    rw [List.zipWith_cons_cons, dotNtt_cons, dotNtt_cons, dotNtt_cons, multiplyNtts_add_left,
      dotNtt_add_left a a' b (by simpa using h), polyAdd_add_add_comm]

theorem dotNtt_zero_right : ∀ (a : List Poly) (m : Nat), dotNtt a (List.replicate m polyZero) = polyZero
  | [], _ => dotNtt_nil_left _
  | _ :: _, 0 => dotNtt_nil_right _
  | x :: a, m + 1 => by
    rw [List.replicate_succ, dotNtt_cons, multiplyNtts_zero_right, dotNtt_zero_right a m, polyAdd_zero]

theorem dotNtt_zero_left : ∀ (m : Nat) (b : List Poly), dotNtt (List.replicate m polyZero) b = polyZero
  | 0, _ => dotNtt_nil_left _
  | _ + 1, [] => dotNtt_nil_right _
  | m + 1, y :: b => by
    rw [List.replicate_succ, dotNtt_cons, multiplyNtts_zero_left, dotNtt_zero_left m b, polyAdd_zero]

/-! ## Module vectors and sums over parties -/

/-- Componentwise sum of two vectors in `R_q^k` or `T_q^k`. -/
abbrev vadd (x y : List Poly) : List Poly := List.zipWith polyAdd x y

/-- The zero vector of `R_q^k`. -/
abbrev vzero (k : Nat) : List Poly := List.replicate k polyZero

/-- `Σ_i x_i`, component by component, from zero: `combine_public_shares` on the parties' `t̂_i`,
and the joint `s`, `e` or `ŝ` of the parties' shares. -/
def vsum (k : Nat) (xs : List (List Poly)) : List Poly := xs.foldl vadd (vzero k)

theorem vadd_length (x y : List Poly) (k : Nat) (hx : x.length = k) (hy : y.length = k) :
    (vadd x y).length = k := by simp [hx, hy]

theorem vzero_vadd : ∀ (x : List Poly), vadd (vzero x.length) x = x
  | [] => rfl
  | x :: xs => by
    simp only [List.length_cons, List.replicate_succ, List.zipWith_cons_cons, zero_polyAdd]
    exact congrArg _ (vzero_vadd xs)

theorem map_ntt_vadd : ∀ (x y : List Poly), (vadd x y).map ntt = vadd (x.map ntt) (y.map ntt)
  | [], _ => by simp
  | _ :: _, [] => by simp
  | x :: xs, y :: ys => by
    simp only [List.zipWith_cons_cons, List.map_cons, ntt_add]
    exact congrArg _ (map_ntt_vadd xs ys)

theorem map_ntt_vzero (k : Nat) : (vzero k).map ntt = vzero k := by
  simp [List.map_replicate, ntt_zero]

/-! ## (a) Key generation on shares -/

/-- `t̂ = Â ∘ ŝ + ê` (Algorithm 13, line 18): what `keygen_from_shares` computes for one party's
`(ŝ_i, ê_i)` and what K-PKE.KeyGen computes for `(ŝ, ê)`. Row `i` of `Â` is `Â[i][·]`. -/
def publicShare (A : List (List Poly)) (sHat eHat : List Poly) : List Poly :=
  List.zipWith polyAdd (A.map fun row => dotNtt row sHat) eHat

/-- K-PKE.KeyGen (Algorithm 13) from `ρ` and the sampled `s`, `e`: lines 4, 16–21. -/
def keyGenFrom (p : Params) (hs : Hashes) (rho : Bytes) (s e : List Poly) : Bytes × Bytes :=
  (encodePolys 12 (publicShare (matrixA p hs rho) (s.map ntt) (e.map ntt)) ++ rho,
    encodePolys 12 (s.map ntt))

/-- **`keyGenFrom` is the spec's K-PKE.KeyGen** with the `s`, `e` it samples from `σ`. -/
theorem kpkeKeyGen_eq (p : Params) (hs : Hashes) (d : Bytes) :
    kpkeKeyGen p hs d =
      keyGenFrom p hs (hs.G (d ++ [UInt8.ofNat p.k])).1
        (sampleVec hs p.k p.eta1 (hs.G (d ++ [UInt8.ofNat p.k])).2 0)
        (sampleVec hs p.k p.eta1 (hs.G (d ++ [UInt8.ofNat p.k])).2 p.k) := rfl

theorem publicShare_add : ∀ (A : List (List Poly)) (x x' y y' : List Poly),
    x.length = x'.length → A.length = y.length → y.length = y'.length →
    publicShare A (vadd x x') (vadd y y') = vadd (publicShare A x y) (publicShare A x' y')
  | [], _, _, _, _, _, _, _ => rfl
  | _ :: _, _, _, [], _, _, h, _ => absurd h (by simp)
  | _ :: _, _, _, _ :: _, [], _, _, h => absurd h (by simp)
  | row :: A, x, x', c :: y, c' :: y', hx, hA, hy => by
    simp only [publicShare, List.map_cons, List.zipWith_cons_cons] at *
    rw [dotNtt_add_right row x x' hx, polyAdd_add_add_comm]
    exact congrArg _ (publicShare_add A x x' y y' hx (by simpa using hA) (by simpa using hy))

theorem publicShare_zero : ∀ (A : List (List Poly)) (m : Nat),
    publicShare A (vzero m) (vzero A.length) = vzero A.length
  | [], _ => rfl
  | row :: A, m => by
    have ih := publicShare_zero A m
    simp only [publicShare, List.map_cons, List.length_cons, List.replicate_succ,
      List.zipWith_cons_cons, dotNtt_zero_right, polyAdd_zero] at ih ⊢
    exact congrArg _ ih

/-- Summing the parties' published values one at a time keeps the form `Â ŝ + ê`. -/
theorem fold_publicShare (A : List (List Poly)) (k : Nat) (hA : A.length = k) :
    ∀ (shares : List (List Poly × List Poly)) (accS accE : List Poly),
      (∀ x ∈ shares, x.1.length = k ∧ x.2.length = k) → accS.length = k → accE.length = k →
      (shares.map fun x => publicShare A (x.1.map ntt) (x.2.map ntt)).foldl vadd
          (publicShare A (accS.map ntt) (accE.map ntt)) =
        publicShare A (((shares.map Prod.fst).foldl vadd accS).map ntt)
          (((shares.map Prod.snd).foldl vadd accE).map ntt)
  | [], _, _, _, _, _ => rfl
  | x :: shares, accS, accE, hx, hS, hE => by
    have h1 := hx x (List.mem_cons_self ..)
    simp only [List.map_cons, List.foldl_cons]
    rw [← publicShare_add A _ _ _ _ (by simp [hS, h1.1]) (by simp [hA, hE]) (by simp [hE, h1.2]),
      ← map_ntt_vadd, ← map_ntt_vadd]
    exact fold_publicShare A k hA shares _ _ (fun y hy => hx y (List.mem_cons_of_mem _ hy))
      (vadd_length _ _ k hS h1.1) (vadd_length _ _ k hE h1.2)

/-- **The published key is K-PKE's key for the summed secret.** For any number of parties and
any shares `(s_i, e_i) ∈ R_q^k × R_q^k`, the coefficientwise sum of the parties' `t̂_i = Â ŝ_i + ê_i`,
encoded with `ρ` (what `combine_public_shares` returns), is the `ek` of K-PKE.KeyGen
(Algorithm 13) with `s = Σ s_i` and `e = Σ e_i`. -/
theorem keygen_shares (p : Params) (hs : Hashes) (rho : Bytes)
    (shares : List (List Poly × List Poly)) (hlen : ∀ x ∈ shares, x.1.length = p.k ∧ x.2.length = p.k) :
    encodePolys 12 (vsum p.k (shares.map fun x =>
        publicShare (matrixA p hs rho) (x.1.map ntt) (x.2.map ntt))) ++ rho =
      (keyGenFrom p hs rho (vsum p.k (shares.map Prod.fst)) (vsum p.k (shares.map Prod.snd))).1 := by
  have hA : (matrixA p hs rho).length = p.k := by simp [matrixA]
  have h0 := publicShare_zero (matrixA p hs rho) p.k
  rw [hA] at h0
  have h1 : publicShare (matrixA p hs rho) ((vzero p.k).map ntt) ((vzero p.k).map ntt) = vzero p.k := by
    rw [map_ntt_vzero]; exact h0
  have h2 := fold_publicShare _ p.k hA shares (vzero p.k) (vzero p.k) hlen (by simp) (by simp)
  rw [h1] at h2
  unfold vsum keyGenFrom
  rw [h2]

/-! ## (b) Decapsulation on shares -/

/-- Algorithm 15, lines 3–4: `u' = Decompress_du(ByteDecode_du(c₁))`. -/
def ctU (p : Params) (c : Bytes) : List Poly :=
  (decodePolys p.du p.k (c.take (32 * p.du * p.k))).map fun l =>
    Vector.ofFn fun (i : Fin 256) => decompress p.du (l.getD i.val 0)

/-- Algorithm 15, line 4: `v' = Decompress_dv(ByteDecode_dv(c₂))`. -/
def ctV (p : Params) (c : Bytes) : Poly :=
  Vector.ofFn fun i => decompress p.dv ((byteDecode p.dv (c.drop (32 * p.du * p.k))).getD i.val 0)

/-- Algorithm 15, line 6 for a secret `ŝ` in the NTT domain:
`w = v' - NTT⁻¹(ŝᵀ ∘ NTT(u'))`. -/
def decryptW (p : Params) (sHat : List Poly) (c : Bytes) : Poly :=
  polySub (ctV p c) (invNtt (dotNtt sHat ((ctU p c).map ntt)))

/-- **`decryptW` is the spec's K-PKE.Decrypt** with `ŝ` decoded from `dk_PKE` (line 5). -/
theorem kpkeDecryptW_eq (p : Params) (dk c : Bytes) :
    kpkeDecryptW p dk c = decryptW p ((decodePolys 12 p.k dk).map polyOfNats) c := rfl

theorem kpkeDecrypt_eq (p : Params) (dk c : Bytes) :
    kpkeDecrypt p dk c =
      byteEncode 1 ((decryptW p ((decodePolys 12 p.k dk).map polyOfNats) c).toList.map (compress 1)) := rfl

theorem ctU_length (p : Params) (c : Bytes) : (ctU p c).length = p.k := by simp [ctU, decodePolys]

/-- What `decaps_share` returns: `[v'] - NTT⁻¹(ŝ_iᵀ ∘ NTT(u'))`, `v'` only at the party with
`holdsV` (`ntt_dot_sub_3329`, after `parse_ciphertext`). -/
def decapsShare (p : Params) (sHat : List Poly) (c : Bytes) (holdsV : Bool) : Poly :=
  polySub (if holdsV then ctV p c else polyZero) (invNtt (dotNtt sHat ((ctU p c).map ntt)))

/-- The parties' `w_i`: party 0 holds `v'`. -/
def wShares (p : Params) (c : Bytes) : List (List Poly) → List Poly
  | [] => []
  | s0 :: rest => decapsShare p s0 c true :: rest.map fun s => decapsShare p s c false

theorem fold_decapsShare (p : Params) (c : Bytes) :
    ∀ (rest : List (List Poly)) (acc : List Poly), (∀ s ∈ rest, s.length = p.k) → acc.length = p.k →
      (rest.map fun s => decapsShare p s c false).foldl polyAdd (decryptW p acc c) =
        decryptW p (rest.foldl vadd acc) c
  | [], _, _, _ => rfl
  | s :: rest, acc, hs, hacc => by
    have h1 := hs s (List.mem_cons_self ..)
    simp only [List.map_cons, List.foldl_cons]
    have step : polyAdd (decryptW p acc c) (decapsShare p s c false) = decryptW p (vadd acc s) c := by
      unfold decryptW decapsShare
      rw [dotNtt_add_left _ _ _ (by rw [hacc, h1]), invNtt_add]
      apply poly_ext
      intro n hn
      simp only [Bool.false_eq_true, ↓reduceIte, co_polyAdd _ _ _ hn, co_polySub _ _ _ hn,
        co_polyZero _ hn]
      ring
    rw [step]
    exact fold_decapsShare p c rest _ (fun t ht => hs t (List.mem_cons_of_mem _ ht))
      (vadd_length _ _ _ hacc h1)

/-- **The parties' decapsulation values sum to K-PKE.Decrypt's `w`.** For any `n ≥ 1` parties
with secret shares `ŝ_i ∈ T_q^k`, the coefficientwise sum of their `decaps_share` outputs is
`v' - NTT⁻¹(ŝᵀ ∘ NTT(u'))` for `ŝ = Σ ŝ_i`. -/
theorem decaps_shares_sum (p : Params) (c : Bytes) (sHats : List (List Poly))
    (hlen : ∀ s ∈ sHats, s.length = p.k) (hne : sHats ≠ []) :
    (wShares p c sHats).foldl polyAdd polyZero = decryptW p (vsum p.k sHats) c := by
  obtain ⟨s0, rest, rfl⟩ : ∃ s0 rest, sHats = s0 :: rest :=
    ⟨sHats.head hne, sHats.tail, (List.cons_head_tail hne).symm⟩
  have h0 := hlen s0 (List.mem_cons_self ..)
  simp only [wShares, List.foldl_cons, zero_polyAdd, vsum]
  have : decapsShare p s0 c true = decryptW p (vadd (vzero p.k) s0) c := by
    rw [← h0, vzero_vadd]; rfl
  rw [this]
  exact fold_decapsShare p c rest _ (fun t ht => hlen t (List.mem_cons_of_mem _ ht))
    (by rw [← h0, vzero_vadd])


/-! ## ByteEncode and ByteDecode (Algorithms 3–6) invert each other -/

/-- `Σ_{j<d} [c j] 2^j`: the sum Algorithms 3 and 6 form. -/
def bsum (c : Nat → Bool) (d : Nat) : Nat :=
  (List.range d).foldl (fun acc j => acc + if c j then 2 ^ j else 0) 0

theorem bsum_succ (c : Nat → Bool) (d : Nat) :
    bsum c (d + 1) = bsum c d + if c d then 2 ^ d else 0 := by
  simp [bsum, List.range_succ, List.foldl_append]

theorem bsum_lt (c : Nat → Bool) : ∀ d, bsum c d < 2 ^ d
  | 0 => by simp [bsum]
  | d + 1 => by
    rw [bsum_succ, Nat.pow_succ]
    have := bsum_lt c d
    split <;> omega

theorem bsum_testBit (c : Nat → Bool) : ∀ d t, t < d → (bsum c d).testBit t = c t
  | 0, _, h => absurd h (Nat.not_lt_zero _)
  | d + 1, t, h => by
    rw [bsum_succ]
    have hl := bsum_lt c d
    rcases Nat.lt_succ_iff_lt_or_eq.1 h with h | rfl
    · by_cases hc : c d
      · simp only [hc, ↓reduceIte]
        rw [Nat.add_comm, Nat.testBit_two_pow_add_gt h, bsum_testBit c d t h]
      · simp only [hc, Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
        exact bsum_testBit c d t h
    · by_cases hc : c t
      · simp only [hc, ↓reduceIte]
        rw [Nat.add_comm, Nat.testBit_two_pow_add_eq, Nat.testBit_lt_two_pow hl]
        rfl
      · simp only [hc, Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
        rw [Nat.testBit_lt_two_pow hl]

theorem bsum_high (c : Nat → Bool) (d t : Nat) (h : d ≤ t) : (bsum c d).testBit t = false :=
  Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (bsum_lt c d) (Nat.pow_le_pow_right (by norm_num) h))

theorem bsum_congr (c c' : Nat → Bool) (d : Nat) (h : ∀ j < d, c j = c' j) : bsum c d = bsum c' d :=
  Nat.eq_of_testBit_eq fun i => by
    by_cases hi : i < d
    · rw [bsum_testBit _ _ _ hi, bsum_testBit _ _ _ hi, h i hi]
    · rw [bsum_high _ _ _ (by omega), bsum_high _ _ _ (by omega)]

theorem beq_one (n : Nat) : (n == 1) = decide (n = 1) := by
  by_cases h : n = 1 <;> simp [h]

/-- The bits of `x`, summed back, are `x mod 2^d`. -/
theorem bsum_bits (x d : Nat) : bsum (fun j => x / 2 ^ j % 2 == 1) d = x % 2 ^ d :=
  Nat.eq_of_testBit_eq fun i => by
    rw [Nat.testBit_mod_two_pow]
    by_cases hi : i < d
    · rw [bsum_testBit _ _ _ hi, Nat.testBit_eq_decide_div_mod_eq]
      simp [hi, beq_one]
    · rw [bsum_high _ _ _ (by omega)]
      simp [hi]

theorem length_flatMap_const {α β : Type} (g : α → List β) (n : Nat) (hg : ∀ a, (g a).length = n) :
    ∀ l : List α, (l.flatMap g).length = l.length * n
  | [] => by simp
  | x :: l => by
    rw [List.flatMap_cons, List.length_append, hg, length_flatMap_const g n hg l, List.length_cons,
      Nat.succ_mul, Nat.add_comm]

theorem getD_flatMap {α β : Type} (g : α → List β) (n : Nat) (hg : ∀ a, (g a).length = n) (dflt : β)
    (x0 : α) : ∀ (l : List α) (i j : Nat), i < l.length → j < n →
      (l.flatMap g).getD (i * n + j) dflt = (g (l.getD i x0)).getD j dflt
  | [], _, _, h, _ => absurd h (by simp)
  | x :: l, 0, j, _, hj => by
    simp only [List.flatMap_cons, Nat.zero_mul, Nat.zero_add, List.getD_cons_zero]
    rw [List.getD_eq_getElem?_getD, List.getElem?_append_left (by rw [hg]; exact hj),
      ← List.getD_eq_getElem?_getD]
  | x :: l, i + 1, j, hi, hj => by
    simp only [List.flatMap_cons, List.getD_cons_succ]
    rw [Nat.succ_mul, List.getD_eq_getElem?_getD, List.getElem?_append_right (by rw [hg]; omega), hg,
      show i * n + n + j - n = i * n + j by omega, ← List.getD_eq_getElem?_getD]
    exact getD_flatMap g n hg dflt x0 l i j (by simpa using hi) hj

theorem chunk_flatMap {α β : Type} (g : α → List β) (n : Nat) (hg : ∀ a, (g a).length = n) (x0 : α) :
    ∀ (l : List α) (i : Nat), i < l.length → ((l.flatMap g).drop (n * i)).take n = g (l.getD i x0)
  | [], _, h => absurd h (by simp)
  | x :: l, 0, _ => by
    simp only [List.flatMap_cons, Nat.mul_zero, List.drop_zero, List.getD_cons_zero]
    exact List.take_left' (hg x)
  | x :: l, i + 1, hi => by
    simp only [List.flatMap_cons, List.getD_cons_succ]
    rw [Nat.mul_succ, Nat.add_comm, ← List.drop_drop, List.drop_left' (hg x)]
    exact chunk_flatMap g n hg x0 l i (by simpa using hi)

theorem getD_range_map {β : Type} (f : Nat → β) (n j : Nat) (dflt : β) (hj : j < n) :
    ((List.range n).map f).getD j dflt = f j := by
  simp [List.getD_eq_getElem?_getD, hj]

theorem length_bitsToBytes (b : List Bool) : (bitsToBytes b).length = b.length / 8 := by
  simp [bitsToBytes]

theorem bitsToBytes_getD (b : List Bool) (i : Nat) (hi : i < b.length / 8) :
    ((bitsToBytes b).getD i 0).toNat = bsum (fun j => b.getD (8 * i + j) false) 8 := by
  unfold bitsToBytes
  rw [getD_range_map _ _ _ _ hi, UInt8.toNat_ofNat']
  exact Nat.mod_eq_of_lt (bsum_lt _ 8)

/-- Algorithm 4 after Algorithm 3 is the identity on whole bytes of bits. -/
theorem bytesToBits_bitsToBytes (b : List Bool) (h8 : b.length % 8 = 0) (t : Nat) (ht : t < b.length) :
    (bytesToBits (bitsToBytes b)).getD t false = b.getD t false := by
  have hlen := length_bitsToBytes b
  have hi : t / 8 < b.length / 8 := by omega
  unfold bytesToBits
  rw [show t = t / 8 * 8 + t % 8 by omega,
    getD_flatMap _ 8 (fun _ => by simp) false 0 _ _ _ (by omega) (Nat.mod_lt _ (by norm_num)),
    getD_range_map _ _ _ _ (Nat.mod_lt _ (by norm_num)), bitsToBytes_getD _ _ hi]
  have := bsum_testBit (fun j => b.getD (8 * (t / 8) + j) false) 8 (t % 8) (Nat.mod_lt _ (by norm_num))
  rw [Nat.testBit_eq_decide_div_mod_eq] at this
  rw [show 8 * (t / 8) + t % 8 = t / 8 * 8 + t % 8 by ring] at this
  simpa [beq_one] using this

/-- The bits Algorithm 5 lays out for a list of `d`-bit values. -/
abbrev encBits (d : Nat) (f : List Nat) : List Bool :=
  f.flatMap fun a => (List.range d).map fun j => a / 2 ^ j % 2 == 1

/-- The modulus of Algorithm 6. -/
abbrev decMod (d : Nat) : Nat := if d < 12 then 2 ^ d else q

/-- **ByteDecode_d ∘ ByteEncode_d is the identity** on 256 values below the modulus of
Algorithm 6, `1 ≤ d ≤ 12` (FIPS 203 §4.2.1). -/
theorem byteDecode_byteEncode (d : Nat) (hd : d ≤ 12) (f : List Nat) (hlen : f.length = 256)
    (hf : ∀ a ∈ f, a < decMod d) : byteDecode d (byteEncode d f) = f := by
  have hb : (encBits d f).length = 256 * d := by
    rw [length_flatMap_const _ d (fun _ => by simp), hlen]
  apply List.ext_getElem (by simp [byteDecode, hlen])
  intro i h1 h2
  rw [hlen] at h2
  simp only [byteDecode, byteEncode, List.getElem_map, List.getElem_range]
  have hbits : ∀ j < d, (bytesToBits (bitsToBytes (encBits d f))).getD (i * d + j) false =
      (f[i] / 2 ^ j % 2 == 1) := by
    intro j hj
    have hij : i * d + j < 256 * d := by nlinarith
    rw [bytesToBits_bitsToBytes _ (by rw [hb]; omega) _ (by rw [hb]; exact hij),
      getD_flatMap _ d (fun _ => by simp) false 0 f i j (by omega) hj, getD_range_map _ _ _ _ hj,
      List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega)]
    rfl
  show bsum (fun j => (bytesToBits (bitsToBytes (encBits d f))).getD (i * d + j) false) d % decMod d = f[i]
  rw [bsum_congr _ _ d hbits, bsum_bits]
  have hfi := hf f[i] (List.getElem_mem _)
  unfold decMod at hfi ⊢
  by_cases h12 : d < 12
  · simp only [h12, ↓reduceIte] at hfi ⊢
    rw [Nat.mod_eq_of_lt hfi, Nat.mod_eq_of_lt hfi]
  · obtain rfl : d = 12 := by omega
    simp only [h12, ↓reduceIte] at hfi ⊢
    have hlt : f[i] < 3329 := hfi
    have h4 : f[i] % 2 ^ 12 = f[i] := Nat.mod_eq_of_lt (by norm_num; omega)
    rw [h4]
    exact Nat.mod_eq_of_lt hlt


theorem length_byteEncode (d : Nat) (f : List Nat) (hf : f.length = 256) :
    (byteEncode d f).length = 32 * d := by
  rw [byteEncode, length_bitsToBytes, length_flatMap_const _ d (fun _ => by simp), hf]
  omega

theorem length_natsOfPoly (f : Poly) : (natsOfPoly f).length = 256 := by simp [natsOfPoly]

theorem length_encodePolys (d : Nat) (v : List Poly) : (encodePolys d v).length = 32 * d * v.length := by
  rw [encodePolys, length_flatMap_const _ (32 * d) (fun f => length_byteEncode d _ (length_natsOfPoly f))]
  ring

theorem natsOfPoly_lt (f : Poly) : ∀ a ∈ natsOfPoly f, a < decMod 12 := by
  intro a ha
  obtain ⟨x, _, rfl⟩ := List.mem_map.1 ha
  exact x.isLt

theorem polyOfNats_natsOfPoly (f : Poly) : polyOfNats (natsOfPoly f) = f := by
  apply Vector.ext
  intro i hi
  apply Fin.ext
  simp [polyOfNats, natsOfPoly, List.getD_eq_getElem?_getD]

/-- **`k` polynomials, encoded and decoded (Algorithm 13 line 19–20, Algorithm 15 line 5).** -/
theorem decodePolys_encodePolys (d k : Nat) (hd : d ≤ 12) (v : List Poly) (hv : v.length = k)
    (hc : ∀ f ∈ v, ∀ a ∈ natsOfPoly f, a < decMod d) :
    decodePolys d k (encodePolys d v) = v.map natsOfPoly := by
  apply List.ext_getElem (by simp [decodePolys, hv])
  intro i h1 h2
  simp only [decodePolys, encodePolys, List.getElem_map, List.getElem_range]
  rw [List.length_map] at h2
  rw [chunk_flatMap _ (32 * d) (fun f => length_byteEncode d _ (length_natsOfPoly f)) polyZero v i h2,
    List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h2, Option.getD_some,
    byteDecode_byteEncode d hd _ (length_natsOfPoly _) (hc _ (List.getElem_mem _))]

/-- The secret the parties jointly hold, encoded as `dk_PKE`, decodes to itself. -/
theorem decode_dkPke (k : Nat) (sHat : List Poly) (hs : sHat.length = k) :
    (decodePolys 12 k (encodePolys 12 sHat)).map polyOfNats = sHat := by
  rw [decodePolys_encodePolys 12 k le_rfl sHat hs (fun f _ => natsOfPoly_lt f), List.map_map]
  conv_rhs => rw [← List.map_id sHat]
  exact List.map_congr_left fun f _ => polyOfNats_natsOfPoly f

/-! ## (c) The joint decode and the joint key -/

theorem vsum_length (k : Nat) (xs : List (List Poly)) (hlen : ∀ s ∈ xs, s.length = k) :
    (vsum k xs).length = k := by
  unfold vsum
  have : ∀ (xs : List (List Poly)) (acc : List Poly), acc.length = k →
      (∀ s ∈ xs, s.length = k) → (xs.foldl vadd acc).length = k := by
    intro xs
    induction xs with
    | nil => intro acc h _; exact h
    | cons x xs ih =>
      intro acc h hx
      exact ih _ (vadd_length _ _ _ h (hx x (List.mem_cons_self ..)))
        (fun s hs => hx s (List.mem_cons_of_mem _ hs))
  exact this xs _ (by simp) hlen

/-- `decode_rounding_bits` (`crates/pqtlsn-mpc/src/gadgets.rs`): the width each of `n` parties
rounds its share to. -/
def roundingBits (n : Nat) : Nat := if n ≤ 3 then 6 else 7

/-- Four times the distance from a decision boundary outside which the rounded decode of `n`
shares at width `roundingBits n` is proved exact (`PqTlsn.LocalRounding`). -/
def decodeMargin (n : Nat) : Nat :=
  if n = 2 then 208 else if n = 3 then 312 else if n = 4 then 208 else 260

/-- The decode circuit of `PqTlsn.Circuit.Decode` on the parties' shares of one coefficient, each
locally rounded to `roundingBits n` bits. -/
def jointBit (ws : List Nat) : Bool :=
  PqTlsn.Circuit.Decode.decodeBit (roundingBits ws.length - 2) (ws.length - 1) ws

/-- The jointly decoded message: bit `i` is `jointBit` on the parties' shares of coefficient `i`,
packed as Algorithm 15 line 7 packs `Compress_1(w)`. -/
def jointMsg (ws : List Poly) : Bytes :=
  byteEncode 1 (List.ofFn fun i : Fin 256 => (jointBit (ws.map fun w => (w[i]).val)).toNat)

/-- The joint shared secret `K = G(m ‖ h)[0:32]`, `h = H(ek)`. -/
def jointKey (hs : Hashes) (h : Bytes) (ws : List Poly) : Bytes := (hs.G (jointMsg ws ++ h)).1

/-- Every coefficient of `w` is outside the margin for `n` parties. -/
def AllClear (n : Nat) (W : Poly) : Prop :=
  ∀ i : Fin 256, PqTlsn.LocalRounding.Clear (decodeMargin n) (W[i]).val

theorem jointBit_eq (ws : List Nat) (h2 : 2 ≤ ws.length) (h5 : ws.length ≤ 5)
    (hq : ∀ w ∈ ws, w < 3329)
    (hclear : PqTlsn.LocalRounding.Clear (decodeMargin ws.length) (ws.sum % 3329)) :
    jointBit ws = decide (PqTlsn.LocalRounding.SpecOne (ws.sum % 3329)) := by
  match ws, h2, h5 with
  | [a, b], _, _ =>
    have hc : PqTlsn.LocalRounding.Clear 208 ((a + b) % 3329) := by simpa [decodeMargin] using hclear
    show PqTlsn.Circuit.Decode.decodeBit 4 1 [a, b] = _
    rw [PqTlsn.Circuit.Decode.decode_n2_k6 a b (hq a (by simp)) (hq b (by simp)) hc]
    simp
  | [a, b, c], _, _ =>
    have hc : PqTlsn.LocalRounding.Clear 312 ((a + b + c) % 3329) := by
      simpa [decodeMargin, Nat.add_assoc] using hclear
    show PqTlsn.Circuit.Decode.decodeBit 4 2 [a, b, c] = _
    rw [PqTlsn.Circuit.Decode.decode_n3_k6 a b c (hq a (by simp)) (hq b (by simp)) (hq c (by simp)) hc]
    simp [Nat.add_assoc]
  | [a, b, c, d], _, _ =>
    have hc : PqTlsn.LocalRounding.Clear 208 ((a + b + c + d) % 3329) := by
      simpa [decodeMargin, Nat.add_assoc] using hclear
    show PqTlsn.Circuit.Decode.decodeBit 5 3 [a, b, c, d] = _
    rw [PqTlsn.Circuit.Decode.decode_n4_k7 a b c d (hq a (by simp)) (hq b (by simp)) (hq c (by simp))
      (hq d (by simp)) hc]
    simp [Nat.add_assoc]
  | [a, b, c, d, e], _, _ =>
    have hc : PqTlsn.LocalRounding.Clear 260 ((a + b + c + d + e) % 3329) := by
      simpa [decodeMargin, Nat.add_assoc] using hclear
    show PqTlsn.Circuit.Decode.decodeBit 5 4 [a, b, c, d, e] = _
    rw [PqTlsn.Circuit.Decode.decode_n5_k7 a b c d e (hq a (by simp)) (hq b (by simp)) (hq c (by simp))
      (hq d (by simp)) (hq e (by simp)) hc]
    simp [Nat.add_assoc]

theorem fold_val (i : Nat) (hi : i < 256) : ∀ (ws : List Poly) (acc : Poly),
    ((ws.foldl polyAdd acc)[i]).val = ((acc[i]).val + (ws.map fun w => (w[i]).val).sum) % 3329
  | [], acc => by
    have h1 : (acc[i]).val < 3329 := (acc[i]).isLt
    simp only [List.foldl_nil, List.map_nil, List.sum_nil, Nat.add_zero]
    exact (Nat.mod_eq_of_lt h1).symm
  | w :: ws, acc => by
    rw [List.foldl_cons, fold_val i hi ws, List.map_cons, List.sum_cons]
    have h1 : (acc[i]).val < 3329 := (acc[i]).isLt
    have h2 : (w[i]).val < 3329 := (w[i]).isLt
    have h3 : ((polyAdd acc w)[i]).val = ((acc[i]).val + (w[i]).val) % 3329 := by
      simp only [polyAdd, Vector.getElem_ofFn, Fin.val_add]
      rfl
    rw [h3]
    omega

theorem compress_one (x : Zq) : compress 1 x = (decide (PqTlsn.LocalRounding.SpecOne x.val)).toNat := by
  have h' : x.val < 3329 := x.isLt
  show (4 * x.val + 3329) / 6658 % 2 = (decide (3329 < 4 * x.val ∧ 4 * x.val < 3 * 3329)).toNat
  by_cases hs : 3329 < 4 * x.val ∧ 4 * x.val < 3 * 3329
  · rw [decide_eq_true hs, Bool.toNat_true]
    omega
  · rw [decide_eq_false hs, Bool.toNat_false]
    omega

/-- **Outside the margin, the circuit decodes `Compress_1` of the summed shares.** -/
theorem jointMsg_eq (ws : List Poly) (h2 : 2 ≤ ws.length) (h5 : ws.length ≤ 5)
    (hclear : AllClear ws.length (ws.foldl polyAdd polyZero)) :
    jointMsg ws = byteEncode 1 ((ws.foldl polyAdd polyZero).toList.map (compress 1)) := by
  unfold jointMsg
  congr 1
  apply List.ext_getElem (by rw [List.length_ofFn, List.length_map, Vector.length_toList])
  intro i h1 _
  have hi : i < 256 := by rw [List.length_ofFn] at h1; exact h1
  simp only [List.getElem_ofFn, List.getElem_map, Vector.getElem_toList, Fin.getElem_fin]
  have hsum := fold_val i hi ws polyZero
  have hz : (polyZero[i]).val = 0 := by simp [polyZero]
  rw [hz, Nat.zero_add] at hsum
  have hc := hclear ⟨i, hi⟩
  simp only [Fin.getElem_fin] at hc
  rw [compress_one, jointBit_eq _ (by simpa using h2) (by simpa using h5)
    (fun w hw => by obtain ⟨x, _, rfl⟩ := List.mem_map.1 hw; exact (x[i]).isLt)
    (by rw [List.length_map, ← hsum]; exact hc), ← hsum]

/-- **(c) The jointly decoded message is K-PKE.Decrypt's message.** For 2 to 5 parties with
shares `ŝ_i` and any ciphertext `c` whose `w` (for `ŝ = Σ ŝ_i`) is outside the margin at every
coefficient, the message the decode circuit outputs is `K-PKE.Decrypt(dk_PKE, c)` for
`dk_PKE = ByteEncode_12(ŝ)`. -/
theorem joint_message (p : Params) (c : Bytes) (sHats : List (List Poly))
    (hlen : ∀ s ∈ sHats, s.length = p.k) (h2 : 2 ≤ sHats.length) (h5 : sHats.length ≤ 5)
    (hclear : AllClear sHats.length (decryptW p (vsum p.k sHats) c)) :
    jointMsg (wShares p c sHats) = kpkeDecrypt p (encodePolys 12 (vsum p.k sHats)) c := by
  have hne : sHats ≠ [] := by rintro rfl; simp at h2
  have hwl : (wShares p c sHats).length = sHats.length := by
    obtain ⟨s0, rest, rfl⟩ : ∃ s0 rest, sHats = s0 :: rest :=
      ⟨sHats.head hne, sHats.tail, (List.cons_head_tail hne).symm⟩
    simp [wShares]
  have hsum := decaps_shares_sum p c sHats hlen hne
  have hvl : (vsum p.k sHats).length = p.k := vsum_length p.k sHats hlen
  rw [jointMsg_eq _ (by rw [hwl]; exact h2) (by rw [hwl]; exact h5) (by rw [hwl, hsum]; exact hclear),
    hsum, kpkeDecrypt_eq, decode_dkPke p.k _ hvl]

theorem dk_parts (a b h z : Bytes) (k : Nat) (ha : a.length = 384 * k) (hb : b.length = 384 * k + 32)
    (hh : h.length = 32) :
    (a ++ b ++ h ++ z).take (384 * k) = a ∧
      ((a ++ b ++ h ++ z).drop (384 * k)).take (384 * k + 32) = b ∧
      ((a ++ b ++ h ++ z).drop (768 * k + 32)).take 32 = h := by
  simp only [List.append_assoc]
  refine ⟨List.take_left' ha, ?_, ?_⟩
  · rw [List.drop_left' ha, List.take_left' hb]
  · rw [show 768 * k + 32 = 384 * k + (384 * k + 32) by ring, ← List.drop_drop, List.drop_left' ha,
      List.drop_left' hb, List.take_left' hh]

/-- **(c) The joint key is the FO-less decapsulation of the summed key.** With
`dk = ByteEncode_12(ŝ) ‖ ek ‖ H(ek) ‖ z` (Algorithm 16's layout), the parties' joint key
`G(m ‖ H(ek))[0:32]` is `decapsNoFo` (Algorithm 18 without lines 7–11). -/
theorem joint_key (p : Params) (hs : Hashes) (c ek z : Bytes) (sHats : List (List Poly))
    (hlen : ∀ s ∈ sHats, s.length = p.k) (h2 : 2 ≤ sHats.length) (h5 : sHats.length ≤ 5)
    (hek : ek.length = 384 * p.k + 32) (hH : (hs.H ek).length = 32)
    (hclear : AllClear sHats.length (decryptW p (vsum p.k sHats) c)) :
    jointKey hs (hs.H ek) (wShares p c sHats) =
      decapsNoFo p hs (encodePolys 12 (vsum p.k sHats) ++ ek ++ hs.H ek ++ z) c := by
  have hvl : (encodePolys 12 (vsum p.k sHats)).length = 384 * p.k := by
    rw [length_encodePolys, vsum_length p.k sHats hlen]
  obtain ⟨h1, -, h3⟩ := dk_parts _ ek (hs.H ek) z p.k hvl hek hH
  unfold jointKey decapsNoFo
  simp only [h1, h3]
  rw [joint_message p c sHats hlen h2 h5 hclear]

/-- **(c) On an honest ciphertext the joint key is ML-KEM.Decaps's key and Encaps's key.** If `c`
is `ML-KEM.Encaps_internal(ek, m)` and K-PKE.Decrypt of `c` under the summed key returns `m` (the
correctness event; its probability is item 2), the joint key equals `ML-KEM.Decaps_internal(dk, c)`
(Algorithm 18, re-encryption check included) and the encapsulated `K`. -/
theorem joint_key_honest (p : Params) (hs : Hashes) (ek z m : Bytes) (sHats : List (List Poly))
    (hlen : ∀ s ∈ sHats, s.length = p.k) (h2 : 2 ≤ sHats.length) (h5 : sHats.length ≤ 5)
    (hek : ek.length = 384 * p.k + 32) (hH : (hs.H ek).length = 32)
    (hclear : AllClear sHats.length (decryptW p (vsum p.k sHats) (encapsInternal p hs ek m).2))
    (hm : kpkeDecrypt p (encodePolys 12 (vsum p.k sHats)) (encapsInternal p hs ek m).2 = m) :
    jointKey hs (hs.H ek) (wShares p (encapsInternal p hs ek m).2 sHats) =
        decapsInternal p hs (encodePolys 12 (vsum p.k sHats) ++ ek ++ hs.H ek ++ z)
          (encapsInternal p hs ek m).2 ∧
      jointKey hs (hs.H ek) (wShares p (encapsInternal p hs ek m).2 sHats) =
        (encapsInternal p hs ek m).1 := by
  have hk := joint_key p hs (encapsInternal p hs ek m).2 ek z sHats hlen h2 h5 hek hH hclear
  have hvl : (encodePolys 12 (vsum p.k sHats)).length = 384 * p.k := by
    rw [length_encodePolys, vsum_length p.k sHats hlen]
  obtain ⟨h1, h2', h3⟩ := dk_parts _ ek (hs.H ek) z p.k hvl hek hH
  have hdec : decapsNoFo p hs (encodePolys 12 (vsum p.k sHats) ++ ek ++ hs.H ek ++ z)
      (encapsInternal p hs ek m).2 = (encapsInternal p hs ek m).1 := by
    unfold decapsNoFo
    simp only [h1, h3, hm]
    rfl
  refine ⟨?_, hk.trans hdec⟩
  rw [hk, hdec]
  unfold decapsInternal
  simp only [h1, h2', h3, hm]
  simp [encapsInternal]

/-- The hypotheses on `H` hold for SHA3-256. -/
theorem sha3_H_length (x : Bytes) : (sha3.H x).length = 32 := by
  simp [sha3, PqTlsn.Spec.Sha3.sha3_256, PqTlsn.Spec.Sha3.sponge, PqTlsn.Spec.Sha3.squeezeBlocks,
    PqTlsn.Spec.Sha3.stateBytes]


theorem fold_map_ntt : ∀ (xs : List (List Poly)) (acc : List Poly),
    (xs.map (List.map ntt)).foldl vadd (acc.map ntt) = (xs.foldl vadd acc).map ntt
  | [], _ => rfl
  | x :: xs, acc => by
    simp only [List.map_cons, List.foldl_cons]
    rw [← map_ntt_vadd]
    exact fold_map_ntt xs _

theorem vsum_map_ntt (k : Nat) (xs : List (List Poly)) :
    vsum k (xs.map (List.map ntt)) = (vsum k xs).map ntt := by
  unfold vsum
  rw [← map_ntt_vzero k, fold_map_ntt, map_ntt_vzero]

/-- What `combine_public_shares` returns for the parties' `(s_i, e_i)`. -/
def combinedEk (p : Params) (hs : Hashes) (rho : Bytes) (shares : List (List Poly × List Poly)) : Bytes :=
  encodePolys 12 (vsum p.k (shares.map fun x =>
    publicShare (matrixA p hs rho) (x.1.map ntt) (x.2.map ntt))) ++ rho

/-- **Item 1, (a) and (c) together.** For 2 to 5 parties holding `(s_i, e_i) ∈ R_q^k × R_q^k`
with the code's rounding widths: the published key is K-PKE.KeyGen's `ek` for `s = Σ s_i`,
`e = Σ e_i`; and on any ciphertext whose `w` clears the margin at every coefficient, the key the
parties derive from their `decaps_share` values through the decode circuit and `G` is the
FO-less decapsulation (`decapsNoFo`) under the ML-KEM decapsulation key
`dk = dk_PKE ‖ ek ‖ H(ek) ‖ z` that K-PKE.KeyGen of `(s, e)` and Algorithm 16 lay out. -/
theorem shares_are_mlkem (p : Params) (hs : Hashes) (hH : ∀ x, (hs.H x).length = 32) (rho z c : Bytes)
    (hrho : rho.length = 32) (shares : List (List Poly × List Poly))
    (hlen : ∀ x ∈ shares, x.1.length = p.k ∧ x.2.length = p.k)
    (h2 : 2 ≤ shares.length) (h5 : shares.length ≤ 5)
    (hclear : AllClear shares.length (decryptW p ((vsum p.k (shares.map Prod.fst)).map ntt) c)) :
    combinedEk p hs rho shares =
        (keyGenFrom p hs rho (vsum p.k (shares.map Prod.fst)) (vsum p.k (shares.map Prod.snd))).1 ∧
      jointKey hs (hs.H (combinedEk p hs rho shares)) (wShares p c (shares.map fun x => x.1.map ntt)) =
        decapsNoFo p hs
          ((keyGenFrom p hs rho (vsum p.k (shares.map Prod.fst)) (vsum p.k (shares.map Prod.snd))).2 ++
            combinedEk p hs rho shares ++ hs.H (combinedEk p hs rho shares) ++ z) c := by
  refine ⟨keygen_shares p hs rho shares hlen, ?_⟩
  have hl1 : ∀ s ∈ shares.map (fun x => x.1.map ntt), s.length = p.k := by
    intro s hs'
    obtain ⟨x, hx, rfl⟩ := List.mem_map.1 hs'
    simpa using (hlen x hx).1
  have hsum : vsum p.k (shares.map fun x => x.1.map ntt) = (vsum p.k (shares.map Prod.fst)).map ntt := by
    rw [← vsum_map_ntt, List.map_map]
    rfl
  have hek : (combinedEk p hs rho shares).length = 384 * p.k + 32 := by
    unfold combinedEk
    rw [List.length_append, length_encodePolys, hrho, vsum_length]
    intro t ht
    obtain ⟨x, hx, rfl⟩ := List.mem_map.1 ht
    simp [publicShare, matrixA, (hlen x hx).2]
  have := joint_key p hs c (combinedEk p hs rho shares) z (shares.map fun x => x.1.map ntt) hl1
    (by simpa using h2) (by simpa using h5) hek (hH _) (by rw [hsum]; simpa using hclear)
  rw [this, hsum]
  rfl

/-! ## (d) The noise sampled inside the computation is FIPS 203's `CBD_2` -/

/-- One `CBD_2` coefficient from four bits `(a₁, a₂, b₁, b₂)`, as Algorithm 8 forms it:
`x - y mod q`, `x = a₁ + a₂`, `y = b₁ + b₂`. -/
def cbdCoeff (u : Fin 4 → Bool) : Zq :=
  Fin.ofNat q ((u 0).toNat + (u 1).toNat + q - ((u 2).toNat + (u 3).toNat))

/-- A polynomial of `CBD_2` coefficients from 256 groups of four bits. -/
def cbdPoly (u : Fin 256 → Fin 4 → Bool) : Poly := Vector.ofFn fun i => cbdCoeff (u i)

/-- 128 bytes, the input of `SamplePolyCBD_2`, as a byte string. -/
def bytesOf (B : Fin 128 → Fin 256) : Bytes := List.ofFn fun j => UInt8.ofNat (B j).val

/-- Bit `4 i + t` of 128 bytes, Algorithm 4's order (bit `8 j + l` is bit `l` of byte `j`). -/
def bitsOf (B : Fin 128 → Fin 256) (i : Fin 256) (t : Fin 4) : Bool :=
  (B ⟨(4 * i.val + t.val) / 8, by omega⟩).val.testBit ((4 * i.val + t.val) % 8)

theorem filter_range_two (c : Nat → Bool) :
    ((List.range 2).filter c).length = (c 0).toNat + (c 1).toNat := by
  simp only [List.range_succ, List.range_zero, List.nil_append, List.filter_append, List.filter_cons,
    List.filter_nil]
  cases c 0 <;> cases c 1 <;> rfl

theorem getD_bytesOf (B : Fin 128 → Fin 256) (j : Nat) (hj : j < 128) :
    ((bytesOf B).getD j 0).toNat = (B ⟨j, hj⟩).val := by
  unfold bytesOf
  rw [List.getD_eq_getElem?_getD, List.getElem?_ofFn]
  simp only [hj, ↓reduceDIte, Option.getD_some, UInt8.toNat_ofNat']
  exact Nat.mod_eq_of_lt (B _).isLt

theorem bytesToBits_bytesOf (B : Fin 128 → Fin 256) (i : Fin 256) (t : Fin 4) :
    (bytesToBits (bytesOf B)).getD (4 * i.val + t.val) false = bitsOf B i t := by
  have hm : 4 * i.val + t.val = (4 * i.val + t.val) / 8 * 8 + (4 * i.val + t.val) % 8 := by omega
  unfold bytesToBits
  rw [hm, getD_flatMap _ 8 (fun _ => by simp) false 0 _ _ _
      (by simp only [bytesOf, List.length_ofFn]; omega) (Nat.mod_lt _ (by norm_num)),
    getD_range_map _ _ _ _ (Nat.mod_lt _ (by norm_num)), getD_bytesOf B _ (by omega), beq_one,
    ← Nat.testBit_eq_decide_div_mod_eq]
  rfl

/-- **Algorithm 8 at `η = 2` is `cbdPoly` of the input's bits.** -/
theorem samplePolyCbd_eq (B : Fin 128 → Fin 256) : samplePolyCbd 2 (bytesOf B) = cbdPoly (bitsOf B) := by
  unfold samplePolyCbd cbdPoly cbdCoeff
  apply Vector.ext
  intro i hi
  simp only [Vector.getElem_ofFn]
  rw [filter_range_two, filter_range_two]
  have e : ∀ t : Fin 4, (bytesToBits (bytesOf B)).getD (4 * i + t.val) false = bitsOf B ⟨i, hi⟩ t :=
    fun t => bytesToBits_bytesOf B ⟨i, hi⟩ t
  have e0 := e 0; have e1 := e 1; have e2 := e 2; have e3 := e 3
  simp only [Fin.val_zero, Fin.val_one, Fin.val_two, Nat.add_zero] at e0 e1 e2 e3
  have h3 : ((3 : Fin 4) : Nat) = 3 := rfl
  rw [h3] at e3
  simp only [show 2 * i * 2 = 4 * i by ring, Nat.add_zero, Nat.add_assoc, Nat.reduceAdd]
  rw [e0, e1, e2, e3]

theorem bitsOf_injective : Function.Injective bitsOf := by
  intro B B' h
  funext j
  apply Fin.ext
  apply Nat.eq_of_testBit_eq
  intro l
  by_cases hl : l < 8
  · have := congrFun (congrFun h ⟨(8 * j.val + l) / 4, by omega⟩) ⟨(8 * j.val + l) % 4, by omega⟩
    unfold bitsOf at this
    have ej : (4 * ((8 * j.val + l) / 4) + (8 * j.val + l) % 4) / 8 = j.val := by omega
    have el : (4 * ((8 * j.val + l) / 4) + (8 * j.val + l) % 4) % 8 = l := by omega
    simp only [ej, el] at this
    exact this
  · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (B j).isLt (by
        calc 256 = 2 ^ 8 := by norm_num
          _ ≤ 2 ^ l := Nat.pow_le_pow_right (by norm_num) (by omega))),
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (B' j).isLt (by
        calc 256 = 2 ^ 8 := by norm_num
          _ ≤ 2 ^ l := Nat.pow_le_pow_right (by norm_num) (by omega)))]

/-- **Uniform bytes are uniform bits**: Algorithm 4 is a bijection from 128 bytes to the 256
groups of four bits that Algorithm 8 reads. -/
theorem bitsOf_bijective : Function.Bijective bitsOf := by
  rw [Fintype.bijective_iff_injective_and_card]
  refine ⟨bitsOf_injective, ?_⟩
  simp only [Fintype.card_fun, Fintype.card_fin, Fintype.card_bool]
  norm_num

/-- The joint bits of `m` polynomials: the XOR of every party's bits. -/
def xorAll {m : Nat} (bits : List (Fin m → Fin 256 → Fin 4 → Bool)) : Fin m → Fin 256 → Fin 4 → Bool :=
  fun r i t => bits.foldr (fun b acc => xor (b r i t) acc) false

theorem xorAll_split {m : Nat} (pre post : List (Fin m → Fin 256 → Fin 4 → Bool))
    (y : Fin m → Fin 256 → Fin 4 → Bool) :
    xorAll (pre ++ y :: post) = fun r i t => xor (y r i t) (xorAll (pre ++ post) r i t) := by
  funext r i t
  unfold xorAll
  induction pre with
  | nil => rfl
  | cons a pre ih =>
    simp only [List.cons_append, List.foldr_cons] at ih ⊢
    rw [ih]
    exact Bool.xor_left_comm _ _ _

/-- **(d) The key-generation noise is exactly FIPS 203's.** Take `m` polynomials (`2k` for `s`
and `e`) and any number of parties. Whatever bits the other parties choose (`pre`, `post`), if
one party's bits `y` are uniform, the joint `CBD_2` polynomials `cbdPoly (xorAll …)` are
distributed exactly as `SamplePolyCBD_2` on uniform 128-byte inputs: every outcome `f` has the
same number of preimages. -/
theorem keygen_noise_exact (m : Nat) (pre post : List (Fin m → Fin 256 → Fin 4 → Bool))
    (f : Fin m → Poly) :
    Fintype.card {y : Fin m → Fin 256 → Fin 4 → Bool //
        (fun r => cbdPoly (xorAll (pre ++ y :: post) r)) = f} =
      Fintype.card {B : Fin m → Fin 128 → Fin 256 //
        (fun r => samplePolyCbd 2 (bytesOf (B r))) = f} := by
  let x := xorAll (pre ++ post)
  let e : (Fin m → Fin 128 → Fin 256) ≃ (Fin m → Fin 256 → Fin 4 → Bool) :=
    (Equiv.piCongrRight fun _ => Equiv.ofBijective bitsOf bitsOf_bijective).trans
      { toFun := fun u r i t => xor (u r i t) (x r i t)
        invFun := fun u r i t => xor (u r i t) (x r i t)
        left_inv := fun u => by funext r i t; simp
        right_inv := fun u => by funext r i t; simp }
  symm
  refine Fintype.card_congr (e.subtypeEquiv fun B => ?_)
  have hx : ∀ r, xorAll (pre ++ (e B) :: post) r = bitsOf (B r) := by
    intro r
    rw [xorAll_split]
    funext i t
    simp [e, x]
  constructor
  · intro hB
    rw [← hB]
    funext r
    rw [hx r, samplePolyCbd_eq]
  · intro hB
    rw [← hB]
    funext r
    rw [hx r, samplePolyCbd_eq]

/-- What the computation outputs: party 0 holds `(c + Σ_j r_j) mod q` with `c = a₁ + a₂ + ¬b₁ + ¬b₂`
the emitted count (`PqTlsn.Circuit.Arith.cbdCount_circuit_eval`), seat 1 holds `-r₁ - 2`, every
other seat `-r_j`; by `PqTlsn.Circuit.Arith.cbd_shares` the shares sum to `cbdCoeff` of the joint
bits. -/
theorem cbd_shares_coeff (u : Fin 4 → Bool) (r : List Int) (hr : r ≠ []) :
    (((((u 0).toNat + (u 1).toNat + (1 - (u 2).toNat) + (1 - (u 3).toNat) : Nat) : Int) + r.sum) % 3329 +
        (-(r.head hr) - 2) + (r.tail.map (fun x => -x)).sum) % 3329 = ((cbdCoeff u).val : Int) := by
  refine (PqTlsn.Circuit.Arith.cbd_shares (u 0) (u 1) (u 2) (u 3) r hr).trans ?_
  unfold cbdCoeff
  cases u 0 <;> cases u 1 <;> cases u 2 <;> cases u 3 <;> decide

end PqTlsnGames.MlKemShares
