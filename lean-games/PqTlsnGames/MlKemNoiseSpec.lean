import PqTlsnGames.MlKemNoise

/-!
# The decryption noise of an honest K-PKE ciphertext, over the executable FIPS 203

`honest_w`: for the key `keyGenFrom p hs rho s e` (Algorithm 13) and the ciphertext
`encryptFrom` (Algorithm 14 with `y`, `e₁`, `e₂` given), coefficient `j` of
`w = v' - NTT⁻¹(ŝᵀ ∘ NTT(u'))` (Algorithm 15, line 6) is `μ_j + (eᵀy - sᵀc)_j + d_j`, the products
written as integer negacyclic convolutions of centred coefficients (`negaDot`), with
`c = u' - NTT⁻¹(Âᵀ ∘ ŷ)` and `d = Decompress(Compress(v)) - v + e₂`.
-/

namespace PqTlsnGames.MlKemNoise

open PqTlsn.Spec.MlKem PqTlsnGames.MlKemAlgebra PqTlsnGames.MlKemShares Polynomial

set_option autoImplicit false

/-! ## Algorithm 14 with its randomness given -/

/-- K-PKE.Encrypt (Algorithm 14) with `y`, `e₁`, `e₂` given: lines 2–8, 18–23 of `kpkeEncrypt`. -/
def encryptFrom (p : Params) (hs : Hashes) (ek : Bytes) (y e1 : List Poly) (e2 : Poly) (m : Bytes) :
    Bytes :=
  let tHat := (decodePolys 12 p.k ek).map polyOfNats
  let rho := (ek.drop (384 * p.k)).take 32
  let A := matrixA p hs rho
  let yHat := y.map ntt
  let At := (List.range p.k).map fun i => (List.range p.k).map fun j => (A.getD j []).getD i polyZero
  let u := List.zipWith polyAdd (At.map fun col => invNtt (dotNtt col yHat)) e1
  let mu : Poly := Vector.ofFn fun i => decompress 1 ((byteDecode 1 m).getD i.val 0)
  let v := polyAdd (polyAdd (invNtt (dotNtt tHat yHat)) e2) mu
  encodePolys p.du (u.map fun f => f.map fun x => Fin.ofNat q (compress p.du x)) |>.append
    (byteEncode p.dv ((natsOfPoly v).map fun x => compress p.dv (Fin.ofNat q x)))

/-- **`encryptFrom` is the spec's K-PKE.Encrypt** with the `y`, `e₁`, `e₂` it samples from `r`. -/
theorem kpkeEncrypt_eq (p : Params) (hs : Hashes) (ek m r : Bytes) :
    kpkeEncrypt p hs ek m r =
      encryptFrom p hs ek (sampleVec hs p.k p.eta1 r 0) (sampleVec hs p.k p.eta2 r p.k)
        (samplePolyCbd p.eta2 (hs.PRF p.eta2 r (UInt8.ofNat (2 * p.k)))) m := rfl

/-- `Âᵀ` as `kpkeEncrypt` forms it. -/
def transposeA (k : Nat) (A : List (List Poly)) : List (List Poly) :=
  (List.range k).map fun i => (List.range k).map fun j => (A.getD j []).getD i polyZero

/-- `NTT⁻¹(Âᵀ ∘ ŷ)`: `u` before `e₁` is added. -/
def uClean (p : Params) (hs : Hashes) (rho : Bytes) (y : List Poly) : List Poly :=
  (transposeA p.k (matrixA p hs rho)).map fun col => invNtt (dotNtt col (y.map ntt))

/-- `NTT⁻¹(t̂ᵀ ∘ ŷ)` with `t̂ = Â ∘ ŝ + ê`. -/
def vClean (p : Params) (hs : Hashes) (rho : Bytes) (s e y : List Poly) : Poly :=
  invNtt (dotNtt (publicShare (matrixA p hs rho) (s.map ntt) (e.map ntt)) (y.map ntt))

/-- Algorithm 14, lines 22–23: the ciphertext of `u`, `v`. -/
def ctBytes (p : Params) (u : List Poly) (v : Poly) : Bytes :=
  encodePolys p.du (u.map fun f => f.map fun x => Fin.ofNat q (compress p.du x)) ++
    byteEncode p.dv ((natsOfPoly v).map fun x => compress p.dv (Fin.ofNat q x))

theorem encryptFrom_eq (p : Params) (hs : Hashes) (ek : Bytes) (y e1 : List Poly) (e2 : Poly)
    (m : Bytes) :
    encryptFrom p hs ek y e1 e2 m =
      ctBytes p (List.zipWith polyAdd (uClean p hs ((ek.drop (384 * p.k)).take 32) y) e1)
        (polyAdd (polyAdd (invNtt (dotNtt ((decodePolys 12 p.k ek).map polyOfNats) (y.map ntt))) e2)
          (mu m)) := rfl

/-! ## List helpers -/

theorem getD_map_of_lt {α β : Type} (f : α → β) (l : List α) (d : β) (d' : α) (i : Nat)
    (hi : i < l.length) : (l.map f).getD i d = f (l.getD i d') := by
  simp [List.getD_eq_getElem?_getD, hi]

theorem getD_zipWith_of_lt {α β γ : Type} (f : α → β → γ) (a : List α) (b : List β) (i : Nat)
    (d : γ) (da : α) (db : β) (ha : i < a.length) (hb : i < b.length) :
    (List.zipWith f a b).getD i d = f (a.getD i da) (b.getD i db) := by
  rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by simp; omega), List.getD_eq_getElem?_getD,
    List.getElem?_eq_getElem ha, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hb]
  simp

theorem getD_map_ntt (x : List Poly) (j : Nat) :
    (x.map ntt).getD j polyZero = ntt (x.getD j polyZero) := by
  rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_map]
  cases x[j]? <;> simp [ntt_zero]

theorem decodePolys_append (d k : Nat) (X Y : Bytes) (hX : X.length = 32 * d * k) :
    decodePolys d k (X ++ Y) = decodePolys d k X := by
  unfold decodePolys
  refine List.map_congr_left fun i hi => ?_
  have hi : i < k := List.mem_range.1 hi
  have h1 : 32 * d * (i + 1) ≤ 32 * d * k := Nat.mul_le_mul_left _ hi
  rw [Nat.mul_succ] at h1
  rw [List.drop_append_of_le_length (by omega),
    List.take_append_of_le_length (by rw [List.length_drop]; omega)]

/-! ## The public key -/

theorem publicShare_length (p : Params) (hs : Hashes) (rho : Bytes) (s e : List Poly)
    (he : e.length = p.k) : (publicShare (matrixA p hs rho) (s.map ntt) (e.map ntt)).length = p.k := by
  simp [publicShare, matrixA, he]

theorem ek_tHat (p : Params) (hs : Hashes) (rho : Bytes) (s e : List Poly) (he : e.length = p.k) :
    (decodePolys 12 p.k (keyGenFrom p hs rho s e).1).map polyOfNats =
      publicShare (matrixA p hs rho) (s.map ntt) (e.map ntt) := by
  simp only [keyGenFrom]
  rw [decodePolys_append _ _ _ _ (by rw [length_encodePolys, publicShare_length p hs rho s e he])]
  exact decode_dkPke _ _ (publicShare_length p hs rho s e he)

theorem ek_rho (p : Params) (hs : Hashes) (rho : Bytes) (s e : List Poly) (hrho : rho.length = 32)
    (he : e.length = p.k) : (((keyGenFrom p hs rho s e).1).drop (384 * p.k)).take 32 = rho := by
  simp only [keyGenFrom]
  rw [List.drop_left' (by rw [length_encodePolys, publicShare_length p hs rho s e he]),
    List.take_of_length_le (by rw [hrho])]

/-! ## Compression and the ciphertext -/

theorem compress_lt (d : Nat) (x : Zq) : compress d x < 2 ^ d :=
  Nat.mod_lt _ (Nat.two_pow_pos d)

theorem pow_lt_q (d : Nat) (hd : d ≤ 11) : 2 ^ d < q :=
  lt_of_le_of_lt (Nat.pow_le_pow_right (by norm_num) hd) (by norm_num)

theorem ofNat_val (x : Zq) : Fin.ofNat q x.val = x :=
  Fin.ext (by rw [Fin.val_ofNat]; exact Nat.mod_eq_of_lt x.isLt)

theorem natsOfPoly_getD (f : Poly) (i : Nat) (hi : i < 256) : (natsOfPoly f).getD i 0 = f[i].val := by
  simp [natsOfPoly, List.getD_eq_getElem?_getD, hi]

theorem ctU_ctBytes (p : Params) (hdu : p.du ≤ 11) (u : List Poly) (hu : u.length = p.k) (v : Poly) :
    ctU p (ctBytes p u v) = u.map fun f => Vector.ofFn fun i => dc p.du f[i] := by
  unfold ctU ctBytes
  rw [List.take_left' (by rw [length_encodePolys, List.length_map, hu]),
    decodePolys_encodePolys p.du p.k (by omega) _ (by simp [hu]) ?_, List.map_map, List.map_map]
  · refine List.map_congr_left fun f _ => ?_
    apply Vector.ext
    intro i hi
    simp only [Function.comp, Vector.getElem_ofFn]
    rw [natsOfPoly_getD _ _ hi, Vector.getElem_map, Fin.val_ofNat,
      Nat.mod_eq_of_lt (lt_trans (compress_lt _ _) (pow_lt_q _ hdu))]
    rfl
  · intro f hf a ha
    obtain ⟨f0, _, rfl⟩ := List.mem_map.1 hf
    unfold natsOfPoly at ha
    rw [Vector.toList_map, List.map_map, List.mem_map] at ha
    obtain ⟨x, _, rfl⟩ := ha
    show (Fin.ofNat q (compress p.du x)).val < decMod p.du
    rw [Fin.val_ofNat]
    unfold decMod
    simp only [show p.du < 12 by omega, ↓reduceIte]
    exact lt_of_le_of_lt (Nat.mod_le _ _) (compress_lt _ _)

theorem ctV_ctBytes (p : Params) (hdv : p.dv ≤ 11) (u : List Poly) (hu : u.length = p.k) (v : Poly) :
    ctV p (ctBytes p u v) = Vector.ofFn fun i => dc p.dv v[i] := by
  unfold ctV ctBytes
  rw [List.drop_left' (by rw [length_encodePolys, List.length_map, hu]),
    byteDecode_byteEncode p.dv (by omega) _ (by simp [length_natsOfPoly]) ?_]
  · apply Vector.ext
    intro i hi
    simp only [Vector.getElem_ofFn]
    rw [getD_map_of_lt _ _ _ 0 _ (by rw [length_natsOfPoly]; exact hi), natsOfPoly_getD _ _ hi,
      ofNat_val]
    rfl
  · intro a ha
    obtain ⟨x, _, rfl⟩ := List.mem_map.1 ha
    show compress p.dv _ < decMod p.dv
    unfold decMod
    simp only [show p.dv < 12 by omega, ↓reduceIte]
    exact compress_lt _ _

/-! ## Coefficients of products in `R_q` -/

theorem root_pow_256 : AdjoinRoot.root modPoly ^ 256 = -1 := by
  have h : AdjoinRoot.mk modPoly (X ^ 256 + 1) = 0 := AdjoinRoot.mk_self
  rw [map_add, map_pow, AdjoinRoot.mk_X, map_one] at h
  exact eq_neg_of_add_eq_zero_left h

theorem nidx_bijective (i : Fin 256) : Function.Bijective (nidx i) := by
  apply Finite.injective_iff_bijective.1
  intro j1 j2 h
  have h1 := j1.isLt
  have h2 := j2.isLt
  have h3 := i.isLt
  simp only [nidx, Fin.mk.injEq] at h
  ext
  omega

theorem root_pow_nidx (i j : Fin 256) :
    AdjoinRoot.root modPoly ^ (i : Nat) * AdjoinRoot.root modPoly ^ (nidx i j : Nat) =
      ((nsgn i j : Int) : Rq) * AdjoinRoot.root modPoly ^ (j : Nat) := by
  rw [← pow_add]
  have hi := i.isLt
  have hj := j.isLt
  have hv : ((nidx i j : Fin 256) : Nat) = ((j : Nat) + 256 - i) % 256 := rfl
  rw [hv]
  unfold nsgn
  split_ifs with h
  · rw [show (i : Nat) + ((j : Nat) + 256 - i) % 256 = j by omega]
    simp
  · rw [show (i : Nat) + ((j : Nat) + 256 - i) % 256 = j + 256 by omega, pow_add, root_pow_256]
    simp

theorem toRq_eq_sum (f : Poly) :
    toRq f = ∑ n : Fin 256, AdjoinRoot.of modPoly (co f n) * AdjoinRoot.root modPoly ^ (n : Nat) := by
  unfold toRq toPoly
  rw [map_sum, Finset.sum_range]
  simp only [map_mul, map_pow, AdjoinRoot.mk_C, AdjoinRoot.mk_X]

/-- The negacyclic product, coefficient by coefficient. -/
def negaPoly (a b : Poly) : Poly :=
  Vector.ofFn fun j => ofZ (∑ i : Fin 256, (nsgn i j : Z) * co a i * co b (nidx i j))

theorem toRq_mul_nega (a b : Poly) : toRq a * toRq b = toRq (negaPoly a b) := by
  rw [toRq_eq_sum a, toRq_eq_sum b, toRq_eq_sum (negaPoly a b), Finset.sum_mul_sum]
  have h : ∀ i : Fin 256,
      ∑ n : Fin 256, AdjoinRoot.of modPoly (co a i) * AdjoinRoot.root modPoly ^ (i : Nat) *
          (AdjoinRoot.of modPoly (co b n) * AdjoinRoot.root modPoly ^ (n : Nat)) =
        ∑ j : Fin 256, AdjoinRoot.of modPoly ((nsgn i j : Z) * co a i * co b (nidx i j)) *
          AdjoinRoot.root modPoly ^ (j : Nat) := by
    intro i
    rw [← (nidx_bijective i).sum_comp]
    refine Finset.sum_congr rfl fun j _ => ?_
    calc _ = AdjoinRoot.of modPoly (co a i) * AdjoinRoot.of modPoly (co b (nidx i j)) *
          (AdjoinRoot.root modPoly ^ (i : Nat) * AdjoinRoot.root modPoly ^ (nidx i j : Nat)) := by ring
      _ = _ := by
        rw [root_pow_nidx]
        simp only [map_mul, map_intCast]
        ring
  rw [Finset.sum_congr rfl fun i _ => h i, Finset.sum_comm]
  refine Finset.sum_congr rfl fun j _ => ?_
  rw [← Finset.sum_mul, ← map_sum]
  unfold negaPoly
  rw [co_ofFn _ _ j.isLt]

theorem toRq_zero : toRq polyZero = 0 := by
  unfold toRq toPoly
  rw [Finset.sum_eq_zero fun n hn => by rw [co_polyZero n (Finset.mem_range.1 hn), map_zero, zero_mul],
    map_zero]

/-- An array denoting `x ∈ R_q`. -/
noncomputable def pre (x : Rq) : Poly := Function.surjInv toRq_surjective x

theorem toRq_pre (x : Rq) : toRq (pre x) = x := Function.surjInv_eq toRq_surjective x

theorem pre_toRq (f : Poly) : pre (toRq f) = f := toRq_injective (toRq_pre _)

/-- Coefficient `j` of an element of `R_q`, an additive map. -/
noncomputable def coR (j : Fin 256) : Rq →+ Z where
  toFun x := co (pre x) j
  map_zero' := by
    show co (pre 0) j = 0
    rw [← toRq_zero, pre_toRq, co_polyZero _ j.isLt]
  map_add' x y := by
    have h : x + y = toRq (polyAdd (pre x) (pre y)) := by rw [toRq_add, toRq_pre, toRq_pre]
    show co (pre (x + y)) j = co (pre x) j + co (pre y) j
    rw [h, pre_toRq, co_polyAdd _ _ _ j.isLt]

theorem coR_toRq (f : Poly) (j : Fin 256) : coR j (toRq f) = co f j := by
  show co (pre (toRq f)) j = co f j
  rw [pre_toRq]

theorem coR_mul (a b : Poly) (j : Fin 256) :
    coR j (toRq a * toRq b) = ∑ i : Fin 256, (nsgn i j : Z) * co a i * co b (nidx i j) := by
  rw [toRq_mul_nega, coR_toRq]
  unfold negaPoly
  rw [co_ofFn _ _ j.isLt]

/-- **Coefficient `j` of a product in `R_q`, as Algorithm 11 computes it, is the negacyclic
convolution**: `X²⁵⁶ = -1`. -/
theorem co_mul_negacyclic (a b : Poly) (j : Fin 256) :
    co (invNtt (multiplyNtts (ntt a) (ntt b))) j =
      ∑ i : Fin 256, (nsgn i j : ZMod 3329) * co a i * co b (nidx i j) := by
  rw [← coR_toRq, toRq_mul, coR_mul]

/-- The centred representative denotes the same residue. -/
theorem cen_cast (x : Zq) : ((cen x : Int) : ZMod 3329) = (x : ZMod 3329) := by
  have h : (((x.val : Nat) : Int) : ZMod 3329) = (x : ZMod 3329) := by
    rw [Int.cast_natCast]
    exact ZMod.natCast_zmod_val (n := 3329) x
  unfold cen
  split_ifs
  · exact h
  · rw [Int.cast_sub, h, show ((3329 : Int) : ZMod 3329) = 0 by decide]
    exact sub_zero _

theorem co_fin (f : Poly) (i : Fin 256) : co f i = ((f[i] : Zq) : Z) := by
  unfold co
  rw [getElem!_pos f i.val i.isLt]
  rfl

theorem negaDot_cast {k : Nat} (a b : Fin k → Fin 256 → Int) (A B : Fin k → Fin 256 → Z)
    (ha : ∀ l i, ((a l i : Int) : Z) = A l i) (hb : ∀ l i, ((b l i : Int) : Z) = B l i) (j : Fin 256) :
    ((negaDot a b j : Int) : Z) = ∑ l, ∑ i, (nsgn i j : Z) * A l i * B l (nidx i j) := by
  unfold negaDot
  push_cast
  simp only [ha, hb, mul_assoc]

/-! ## Module arithmetic in `R_q` -/

theorem invNtt_zero : invNtt polyZero = polyZero := by
  conv_lhs => rw [← ntt_zero]
  exact invNtt_ntt _

theorem toRq_invNtt_dot : ∀ (a b : List Poly) (k : Nat), a.length = k → b.length = k →
    toRq (invNtt (dotNtt a b)) =
      ∑ l : Fin k, toRq (invNtt (a.getD l polyZero)) * toRq (invNtt (b.getD l polyZero))
  | [], _, k, ha, _ => by
    subst ha
    simp [dotNtt_nil_left, invNtt_zero, toRq_zero]
  | _ :: _, [], k, ha, hb => by
    simp only [List.length_cons, List.length_nil] at ha hb
    omega
  | x :: a, y :: b, k, ha, hb => by
    obtain ⟨k, rfl⟩ : ∃ k', k = k' + 1 := ⟨a.length, by simp at ha; omega⟩
    rw [dotNtt_cons, invNtt_add, toRq_add, toRq_dot,
      toRq_invNtt_dot a b k (by simpa using ha) (by simpa using hb), Fin.sum_univ_succ]
    simp only [Fin.val_zero, Fin.val_succ, List.getD_cons_zero, List.getD_cons_succ]

theorem row_length (p : Params) (hs : Hashes) (rho : Bytes) (i : Nat) (hi : i < p.k) :
    ((matrixA p hs rho).getD i []).length = p.k := by
  unfold matrixA
  rw [getD_range_map _ _ _ _ hi]
  simp

theorem uClean_rq (p : Params) (hs : Hashes) (rho : Bytes) (y : List Poly) (hy : y.length = p.k)
    (l : Nat) (hl : l < p.k) :
    toRq ((uClean p hs rho y).getD l polyZero) =
      ∑ j : Fin p.k, toRq (invNtt (((matrixA p hs rho).getD j []).getD l polyZero)) *
        toRq (y.getD j polyZero) := by
  unfold uClean transposeA
  rw [getD_map_of_lt _ _ _ [] _ (by simp [hl]), getD_range_map _ _ _ _ hl,
    toRq_invNtt_dot _ _ p.k (by simp) (by simp [hy])]
  refine Finset.sum_congr rfl fun j _ => ?_
  rw [getD_range_map _ _ _ _ j.isLt, getD_map_ntt, invNtt_ntt]

theorem vClean_rq (p : Params) (hs : Hashes) (rho : Bytes) (s e y : List Poly) (hs' : s.length = p.k)
    (he : e.length = p.k) (hy : y.length = p.k) :
    toRq (vClean p hs rho s e y) =
      ∑ i : Fin p.k, (∑ j : Fin p.k, toRq (invNtt (((matrixA p hs rho).getD i []).getD j polyZero)) *
        toRq (s.getD j polyZero) + toRq (e.getD i polyZero)) * toRq (y.getD i polyZero) := by
  unfold vClean
  rw [toRq_invNtt_dot _ _ p.k (publicShare_length p hs rho s e he) (by simp [hy])]
  refine Finset.sum_congr rfl fun i _ => ?_
  rw [getD_map_ntt, invNtt_ntt]
  refine congrArg (· * _) ?_
  unfold publicShare
  rw [getD_zipWith_of_lt _ _ _ _ polyZero polyZero polyZero (by simp [matrixA]) (by simp [he]),
    getD_map_of_lt _ _ _ [] _ (by simp [matrixA]), getD_map_ntt, invNtt_add, toRq_add, invNtt_ntt,
    toRq_invNtt_dot _ _ p.k (row_length p hs rho i i.isLt) (by simp [hs'])]
  refine congrArg (· + _) ?_
  refine Finset.sum_congr rfl fun j _ => ?_
  rw [getD_map_ntt, invNtt_ntt]

theorem decrypt_rq (p : Params) (sl : List Poly) (hsl : sl.length = p.k) (c : Bytes) :
    toRq (decryptW p (sl.map ntt) c) =
      toRq (ctV p c) - ∑ l : Fin p.k, toRq (sl.getD l polyZero) * toRq ((ctU p c).getD l polyZero) := by
  unfold decryptW
  rw [toRq_sub, toRq_invNtt_dot _ _ p.k (by simp [hsl]) (by simp [ctU_length])]
  refine congrArg (_ - ·) ?_
  refine Finset.sum_congr rfl fun l _ => ?_
  rw [getD_map_ntt, getD_map_ntt, invNtt_ntt, invNtt_ntt]

/-- `c_l = u'_l - uClean_l`: `e₁` plus the compression error of `u`. -/
def cPoly (p : Params) (hs : Hashes) (rho : Bytes) (y e1 : List Poly) (l : Nat) : Poly :=
  Vector.ofFn fun i => dc p.du (((uClean p hs rho y).getD l polyZero)[i] + (e1.getD l polyZero)[i]) -
    ((uClean p hs rho y).getD l polyZero)[i]

theorem ctU_honest (p : Params) (hdu : p.du ≤ 11) (hs : Hashes) (rho : Bytes) (y e1 : List Poly)
    (he1 : e1.length = p.k) (v : Poly) (l : Fin p.k) :
    (ctU p (ctBytes p (List.zipWith polyAdd (uClean p hs rho y) e1) v)).getD l polyZero =
      polyAdd ((uClean p hs rho y).getD l polyZero) (cPoly p hs rho y e1 l) := by
  have hU : (uClean p hs rho y).length = p.k := by simp [uClean, transposeA]
  rw [ctU_ctBytes p hdu _ (by simp [hU, he1]) v, getD_map_of_lt _ _ _ polyZero _ (by simp [hU, he1]),
    getD_zipWith_of_lt _ _ _ _ polyZero polyZero polyZero (by simp [hU]) (by simp [he1])]
  apply Vector.ext
  intro i hi
  simp [polyAdd, cPoly]

theorem key_identity {R : Type} [CommRing R] (k : Nat) (a : Fin k → Fin k → R) (S E Y C : Fin k → R)
    (V : R) :
    V - ∑ l, S l * (∑ j, a j l * Y j + C l) =
      V - ∑ i, (∑ j, a i j * S j + E i) * Y i + ∑ l, E l * Y l - ∑ l, S l * C l := by
  have h1 : ∑ l, S l * (∑ j, a j l * Y j + C l) = ∑ j, ∑ l, a j l * S l * Y j + ∑ l, S l * C l := by
    simp only [mul_add, Finset.sum_add_distrib, Finset.mul_sum]
    rw [Finset.sum_comm]
    congr 1
    exact Finset.sum_congr rfl fun _ _ => Finset.sum_congr rfl fun _ _ => by ring
  have h2 : ∑ i, (∑ j, a i j * S j + E i) * Y i = ∑ i, ∑ j, a i j * S j * Y i + ∑ i, E i * Y i := by
    simp only [add_mul, Finset.sum_add_distrib, Finset.sum_mul]
  rw [h1, h2]
  ring

theorem w_rq (p : Params) (hdu : p.du ≤ 11) (hs : Hashes) (rho : Bytes) (s e y e1 : List Poly)
    (hs' : s.length = p.k) (he : e.length = p.k) (hy : y.length = p.k) (he1 : e1.length = p.k)
    (v : Poly) :
    toRq (decryptW p (s.map ntt) (ctBytes p (List.zipWith polyAdd (uClean p hs rho y) e1) v)) =
      toRq (ctV p (ctBytes p (List.zipWith polyAdd (uClean p hs rho y) e1) v)) -
        toRq (vClean p hs rho s e y) +
        ∑ l : Fin p.k, toRq (e.getD l polyZero) * toRq (y.getD l polyZero) -
        ∑ l : Fin p.k, toRq (s.getD l polyZero) * toRq (cPoly p hs rho y e1 l) := by
  rw [decrypt_rq p s hs', vClean_rq p hs rho s e y hs' he hy]
  simp only [ctU_honest p hdu hs rho y e1 he1, toRq_add,
    fun l : Fin p.k => uClean_rq p hs rho y hy l l.isLt]
  exact key_identity p.k (fun i j => toRq (invNtt (((matrixA p hs rho).getD i []).getD j polyZero)))
    (fun l => toRq (s.getD l polyZero)) (fun l => toRq (e.getD l polyZero))
    (fun l => toRq (y.getD l polyZero)) (fun l => toRq (cPoly p hs rho y e1 l)) _

/-! ## The main theorem -/

theorem toZ_d (a b c d : Zq) :
    MlKemAlgebra.toZ (d - (a + b + c) + b) =
      MlKemAlgebra.toZ d - (MlKemAlgebra.toZ a + MlKemAlgebra.toZ b + MlKemAlgebra.toZ c) +
        MlKemAlgebra.toZ b := rfl

theorem getElem_polyAdd (f g : Poly) (i : Fin 256) : (polyAdd f g)[i] = f[i] + g[i] := by
  simp [polyAdd]

/-- **Honest K-PKE decryption is `μ` plus integer noise.** Coefficient `j` of
`w = v' - NTT⁻¹(ŝᵀ ∘ NTT(u'))` for the honest key and ciphertext is
`μ_j + (eᵀy - sᵀc)_j + d_j`, with `c_l = Decompress(Compress(uClean_l + e₁_l)) - uClean_l` and
`d_j = Decompress(Compress(v_j)) - v_j + e₂_j`, `v = vClean + e₂ + μ`. -/
theorem honest_w (p : Params) (hp : p = mlkem768 ∨ p = mlkem1024) (hs : Hashes) (rho : Bytes)
    (hrho : rho.length = 32) (s e y e1 : List Poly) (hs' : s.length = p.k) (he : e.length = p.k)
    (hy : y.length = p.k) (he1 : e1.length = p.k) (e2 : Poly) (m : Bytes) (j : Fin 256) :
    co (decryptW p (s.map ntt) (encryptFrom p hs (keyGenFrom p hs rho s e).1 y e1 e2 m)) j =
      co (mu m) j +
        (((negaDot (cenVec p.k e) (cenVec p.k y) j -
            negaDot (cenVec p.k s) (fun l i => cen (dc p.du (((uClean p hs rho y).getD l.val polyZero)[i] +
              (e1.getD l.val polyZero)[i]) - ((uClean p hs rho y).getD l.val polyZero)[i])) j : Int) : ZMod 3329) +
        MlKemAlgebra.toZ (dc p.dv ((vClean p hs rho s e y)[j] + e2[j] + (mu m)[j]) -
            ((vClean p hs rho s e y)[j] + e2[j] + (mu m)[j]) + e2[j] : Zq)) := by
  have hdu : p.du ≤ 11 := by rcases hp with rfl | rfl <;> decide
  have hdv : p.dv ≤ 11 := by rcases hp with rfl | rfl <;> decide
  have hU : (uClean p hs rho y).length = p.k := by simp [uClean, transposeA]
  have hc : encryptFrom p hs (keyGenFrom p hs rho s e).1 y e1 e2 m =
      ctBytes p (List.zipWith polyAdd (uClean p hs rho y) e1)
        (polyAdd (polyAdd (vClean p hs rho s e y) e2) (mu m)) := by
    rw [encryptFrom_eq, ek_tHat p hs rho s e he, ek_rho p hs rho s e hrho he]
    rfl
  rw [hc, ← coR_toRq, w_rq p hdu hs rho s e y e1 hs' he hy he1,
    ctV_ctBytes p hdv _ (by simp [hU, he1])]
  simp only [map_sub, map_add, map_sum, coR_toRq, coR_mul]
  rw [Int.cast_sub,
    negaDot_cast (cenVec p.k e) (cenVec p.k y) (fun l i => co (e.getD l polyZero) i)
      (fun l i => co (y.getD l polyZero) i) (fun l i => by rw [cenVec, cen_cast, co_fin])
      (fun l i => by rw [cenVec, cen_cast, co_fin]),
    negaDot_cast (cenVec p.k s) _ (fun l i => co (s.getD l polyZero) i)
      (fun l i => co (cPoly p hs rho y e1 l) i) (fun l i => by rw [cenVec, cen_cast, co_fin])
      (fun l i => by rw [cen_cast, cPoly, co_ofFn _ _ i.isLt]),
    co_ofFn _ _ j.isLt]
  simp only [Fin.eta, getElem_polyAdd, co_fin]
  rw [toZ_d]
  have key : ∀ (D V E2 M S1 S2 : Z), D - V + S1 - S2 = M + (S1 - S2 + (D - (V + E2 + M) + E2)) := by
    intros
    ring
  exact key _ _ _ _ _ _

end PqTlsnGames.MlKemNoise
