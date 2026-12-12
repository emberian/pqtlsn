import PqTlsn.Spec.Gcm
import PqTlsn.Spec.Gf128Alg

/-! # `PqTlsn.Spec.GcmFacts` — the byte layout of `PqTlsn.Spec.Gcm`

Byte- and bit-level facts about the GCM definitions, in the form a circuit proof consumes them:
which bit of `ofBlock` is which bit of which byte (and back for `toBlock`), byte `j` of `GCTR` as
`X[j]` XOR a keystream byte, the shape of the GHASH input (`ghashBlocks`), the TLS record nonce and
counter blocks byte by byte, and the tag of a record byte by byte. Nothing here evaluates AES. -/

namespace PqTlsn.Spec.Gcm

open PqTlsn.Spec.Gf128

set_option autoImplicit false

theorem getD_of_lt {α : Type} {l : List α} {i : Nat} (d : α) (h : i < l.length) : l.getD i d = l[i] := by
  simp [List.getD_eq_getElem?_getD, h]

/-! ## Field elements and blocks -/

theorem ofBlock_fold_testBit (x : List UInt8) (n c : Nat) :
    ((List.range n).foldl (fun acc i => if (x.getD (i / 8) 0).toNat.testBit (7 - i % 8) then acc ||| 2 ^ i else acc)
      0).testBit c = (decide (c < n) && (x.getD (c / 8) 0).toNat.testBit (7 - c % 8)) := by
  induction n with
  | zero => simp
  | succ n ih =>
    rw [List.range_succ, List.foldl_append, List.foldl_cons, List.foldl_nil]
    split
    · rename_i hb
      rw [Nat.testBit_or, ih, Nat.testBit_two_pow]
      rcases Nat.lt_trichotomy c n with h | rfl | h
      · simp [h, show n ≠ c by omega, show c < n + 1 by omega]
      · simpa using hb
      · simp [show ¬ c < n by omega, show n ≠ c by omega, show ¬ c < n + 1 by omega]
    · rename_i hb
      rw [ih]
      rcases Nat.lt_trichotomy c n with h | rfl | h
      · simp [h, show c < n + 1 by omega]
      · simpa using hb
      · simp [show ¬ c < n by omega, show ¬ c < n + 1 by omega]

theorem ofBlock_testBit (x : List UInt8) (c : Nat) (hc : c < 128) :
    (ofBlock x).testBit c = (x.getD (c / 8) 0).toBitVec.getLsbD (7 - c % 8) := by
  rw [ofBlock, ofBlock_fold_testBit]
  simp only [hc, decide_true, Bool.true_and]
  rfl

theorem ofBlock_lt (x : List UInt8) : ofBlock x < 2 ^ 128 :=
  Nat.lt_pow_two_of_testBit _ fun i hi => by
    rw [ofBlock, ofBlock_fold_testBit]
    simp [show ¬ i < 128 by omega]

theorem toBlock_length (p : Nat) : (toBlock p).length = 16 := by
  simp [toBlock]

theorem toBlock_fold_testBit (p j n b : Nat) (hn : n ≤ 8) :
    ((List.range n).foldl (fun acc b => if p.testBit (8 * j + b) then acc ||| 2 ^ (7 - b) else acc) 0).testBit b =
      (decide (b < 8) && decide (7 - b < n) && p.testBit (8 * j + (7 - b))) := by
  induction n with
  | zero => simp
  | succ n ih =>
    rw [List.range_succ, List.foldl_append, List.foldl_cons, List.foldl_nil]
    have e : ¬ 7 - n = b → (decide (b < 8) && decide (7 - b < n + 1)) = (decide (b < 8) && decide (7 - b < n)) := by
      intro h
      by_cases h1 : b < 8
      · simp only [h1, decide_true, Bool.true_and, decide_eq_decide]
        omega
      · simp [h1]
    split
    · rename_i hb
      rw [Nat.testBit_or, ih (by omega), Nat.testBit_two_pow]
      by_cases h : 7 - n = b
      · have : 7 - b = n := by omega
        simp [h, this, hb, show b < 8 by omega]
      · rw [e h]
        simp [h]
    · rename_i hb
      rw [ih (by omega)]
      by_cases h : 7 - n = b
      · have : 7 - b = n := by omega
        simp [this, hb]
      · rw [e h]

theorem toBlock_bit (p j b : Nat) (hj : j < 16) (hb : b < 8) :
    ((toBlock p).getD j 0).toBitVec.getLsbD b = p.testBit (8 * j + 7 - b) := by
  rw [toBlock, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hj]
  change (UInt8.ofNat _).toNat.testBit b = _
  rw [UInt8.toNat_ofNat', Nat.testBit_mod_two_pow, toBlock_fold_testBit _ _ _ _ (Nat.le_refl _)]
  simp only [show b < 8 from hb, decide_true, Bool.true_and, show 7 - b < 8 by omega,
    show 8 * j + (7 - b) = 8 * j + 7 - b by omega]

/-! ## `CIPH` and `GCTR` -/

theorem ciph_length (key x : List UInt8) : (ciph key x).length = 16 := by
  simp [ciph]

theorem gctr_nil (key iv : List UInt8) (c0 : Nat) : gctr key iv c0 [] = [] := by
  simp [gctr]

/-- The first block of `GCTR`, then the rest under the next counter. -/
theorem gctr_step (key iv : List UInt8) (c0 : Nat) (x : List UInt8) (hx : 0 < x.length) :
    gctr key iv c0 x =
      List.zipWith (· ^^^ ·) (x.take 16) (ciph key (counterBlock iv c0)) ++ gctr key iv (c0 + 1) (x.drop 16) := by
  unfold gctr
  rw [show (x.length + 15) / 16 = ((x.drop 16).length + 15) / 16 + 1 by rw [List.length_drop]; omega,
    List.range_succ_eq_map, List.flatMap_cons, List.flatMap_map]
  simp only [Nat.mul_zero, List.drop_zero, Nat.add_zero, Nat.succ_eq_add_one]
  congr 2
  funext i
  rw [List.drop_drop, show 16 + 16 * i = 16 * (i + 1) by omega, show c0 + 1 + i = c0 + (i + 1) by omega]

theorem gctr_length_aux (key iv : List UInt8) :
    ∀ (n c0 : Nat) (x : List UInt8), x.length ≤ 16 * n → (gctr key iv c0 x).length = x.length
  | 0, c0, x, h => by
    rw [List.eq_nil_of_length_eq_zero (by omega : x.length = 0), gctr_nil]
  | n + 1, c0, x, h => by
    by_cases hx : x.length = 0
    · rw [List.eq_nil_of_length_eq_zero hx, gctr_nil]
    · rw [gctr_step _ _ _ _ (by omega), List.length_append,
        gctr_length_aux key iv n _ _ (by rw [List.length_drop]; omega)]
      simp only [List.length_zipWith, List.length_take, ciph_length, List.length_drop]
      omega

theorem gctr_length (key iv : List UInt8) (c0 : Nat) (x : List UInt8) : (gctr key iv c0 x).length = x.length :=
  gctr_length_aux key iv x.length c0 x (by omega)

theorem gctr_getD_aux (key iv : List UInt8) :
    ∀ (n c0 : Nat) (x : List UInt8) (j : Nat), x.length ≤ 16 * n → j < x.length →
      (gctr key iv c0 x).getD j 0 = x.getD j 0 ^^^ (ciph key (counterBlock iv (c0 + j / 16))).getD (j % 16) 0
  | 0, c0, x, j, h, hj => by omega
  | n + 1, c0, x, j, h, hj => by
    rw [gctr_step _ _ _ _ (by omega)]
    by_cases hj16 : j < 16
    · have hl : j < (List.zipWith (· ^^^ ·) (x.take 16) (ciph key (counterBlock iv c0))).length := by
        simp only [List.length_zipWith, List.length_take, ciph_length]
        omega
      rw [getD_of_lt _ (by rw [List.length_append]; omega), List.getElem_append_left hl, List.getElem_zipWith,
        List.getElem_take, getD_of_lt _ hj, getD_of_lt _ (by rw [ciph_length]; omega)]
      simp only [Nat.div_eq_of_lt hj16, Nat.add_zero, Nat.mod_eq_of_lt hj16]
    · have hl : (List.zipWith (· ^^^ ·) (x.take 16) (ciph key (counterBlock iv c0))).length = 16 := by
        simp only [List.length_zipWith, List.length_take, ciph_length]
        omega
      rw [List.getD_eq_getElem?_getD, List.getElem?_append_right (by omega), ← List.getD_eq_getElem?_getD, hl,
        gctr_getD_aux key iv n _ _ _ (by rw [List.length_drop]; omega) (by rw [List.length_drop]; omega),
        List.getD_eq_getElem?_getD, List.getElem?_drop, show 16 + (j - 16) = j by omega,
        ← List.getD_eq_getElem?_getD, show c0 + 1 + (j - 16) / 16 = c0 + j / 16 by omega,
        show (j - 16) % 16 = j % 16 by omega]

theorem gctr_getD (key iv : List UInt8) (c0 : Nat) (x : List UInt8) (j : Nat) (hj : j < x.length) :
    (gctr key iv c0 x).getD j 0 = x.getD j 0 ^^^ (ciph key (counterBlock iv (c0 + j / 16))).getD (j % 16) 0 :=
  gctr_getD_aux key iv x.length c0 x j (by omega) hj

/-! ## The GHASH input -/

theorem pad16_length (x : List UInt8) : (pad16 x).length = 16 * ((x.length + 15) / 16) := by
  simp only [pad16, List.length_append, List.length_replicate]
  omega

theorem pad16_getD (x : List UInt8) (i : Nat) : (pad16 x).getD i 0 = x.getD i 0 := by
  simp only [pad16, List.getD_eq_getElem?_getD, List.getElem?_append, List.getElem?_replicate]
  split
  · rfl
  · rename_i h
    rw [List.getElem?_eq_none (by omega)]
    split <;> rfl

theorem blocks_length (x : List UInt8) : (blocks x).length = x.length / 16 := by
  simp [blocks]

theorem blocks_mem_length (x : List UInt8) (b : List UInt8) (hb : b ∈ blocks x) : b.length = 16 := by
  simp only [blocks, List.mem_map, List.mem_range] at hb
  obtain ⟨i, hi, rfl⟩ := hb
  simp only [List.length_take, List.length_drop]
  have : 16 * i + 16 ≤ x.length := by
    have := Nat.div_mul_le_self x.length 16
    have : 16 * (i + 1) ≤ 16 * (x.length / 16) := Nat.mul_le_mul_left 16 hi
    omega
  omega

theorem lenBlock_length (a c : Nat) : (lenBlock a c).length = 16 := by
  simp [lenBlock, PqTlsn.Spec.Kdf.be64]

theorem ghashBlocks_length (hdr ct : List UInt8) (hh : hdr.length = 5) :
    (ghashBlocks hdr ct).length = 2 + (ct.length + 15) / 16 := by
  simp only [ghashBlocks, List.length_append, blocks_length, pad16_length, hh, List.length_singleton]
  omega

theorem ghashBlocks_block_length (hdr ct : List UInt8) : ∀ b ∈ ghashBlocks hdr ct, b.length = 16 := by
  intro b hb
  simp only [ghashBlocks, List.mem_append, List.mem_singleton] at hb
  rcases hb with (hb | hb) | rfl
  · exact blocks_mem_length _ b hb
  · exact blocks_mem_length _ b hb
  · exact lenBlock_length _ _

/-- Slot 2 of the reversed GHASH input is the last ciphertext block, zero-padded. -/
theorem ghashBlocks_last_ct (hdr ct : List UInt8) (hh : hdr.length = 5) (hl : 0 < ct.length) (o : Nat) (ho : o < 16) :
    ((ghashBlocks hdr ct).reverse.getD 1 []).getD o 0 = ct.getD (16 * ((ct.length - 1) / 16) + o) 0 := by
  have hA : (blocks (pad16 hdr)).length = 1 := by
    rw [blocks_length, pad16_length, hh]
  have hC : (blocks (pad16 ct)).length = (ct.length + 15) / 16 := by
    rw [blocks_length, pad16_length]
    omega
  have hn : (ghashBlocks hdr ct).length = 2 + (ct.length + 15) / 16 := ghashBlocks_length hdr ct hh
  have hlast : (ghashBlocks hdr ct).reverse.getD 1 [] = ((pad16 ct).drop (16 * ((ct.length - 1) / 16))).take 16 := by
    rw [List.getD_eq_getElem?_getD, List.getElem?_reverse (by omega), hn, ghashBlocks,
      List.getElem?_append_left (by rw [List.length_append, hA, hC]; omega),
      List.getElem?_append_right (by rw [hA]; omega), hA, blocks, List.getElem?_map,
      List.getElem?_range (by rw [pad16_length]; omega)]
    simp only [Option.map_some, Option.getD_some]
    congr 3
    omega
  rw [hlast, List.getD_eq_getElem?_getD, List.getElem?_take]
  simp only [ho, ↓reduceIte]
  rw [List.getElem?_drop, ← List.getD_eq_getElem?_getD, pad16_getD]

/-! ## Nonces and counter blocks -/

theorem be64_length (n : Nat) : (PqTlsn.Spec.Kdf.be64 n).length = 8 := by
  simp [PqTlsn.Spec.Kdf.be64]

theorem be32_length (n : Nat) : (be32 n).length = 4 := by
  simp [be32]

theorem recordNonce_length (iv : List UInt8) (hiv : iv.length = 12) (seq : Nat) : (recordNonce iv seq).length = 12 := by
  simp [recordNonce, hiv, be64_length]

theorem recordNonce_getD (iv : List UInt8) (hiv : iv.length = 12) (seq i : Nat) (hi : i < 12) :
    (recordNonce iv seq).getD i 0 =
      if i < 4 then iv.getD i 0 else iv.getD i 0 ^^^ (PqTlsn.Spec.Kdf.be64 seq).getD (i - 4) 0 := by
  rw [recordNonce, show ([0, 0, 0, 0] : List UInt8) = List.replicate 4 0 from rfl]
  rw [getD_of_lt _ (by simp [hiv, be64_length]; omega), List.getElem_zipWith, getD_of_lt _ (by omega)]
  split
  · rename_i h4
    rw [List.getElem_append_left (by simp; omega), List.getElem_replicate, UInt8.xor_zero]
  · rename_i h4
    rw [List.getElem_append_right (by simp; omega), getD_of_lt _ (by rw [be64_length]; omega)]
    simp

set_option linter.unusedVariables false in
theorem counterBlock_getD (n : List UInt8) (hn : n.length = 12) (c i : Nat) (hi : i < 16) :
    (counterBlock n c).getD i 0 = if i < 12 then n.getD i 0 else (be32 (c % 2 ^ 32)).getD (i - 12) 0 := by
  rw [counterBlock, List.getD_eq_getElem?_getD, List.getElem?_append, hn]
  split <;> rw [← List.getD_eq_getElem?_getD]

/-! ## The tag -/

theorem tag_length (key iv a c : List UInt8) : (tag key iv a c).length = 16 := by
  rw [tag, gctr_length, ghashB, toBlock_length]

theorem tag_getD (key iv a c : List UInt8) (j : Nat) (hj : j < 16) :
    (tag key iv a c).getD j 0 =
      (toBlock (ghash (ofBlock (hashKey key)) ((ghashBlocks a c).map ofBlock))).getD j 0 ^^^
        (ciph key (counterBlock iv 1)).getD j 0 := by
  rw [tag, gctr_getD _ _ _ _ _ (by rw [ghashB, toBlock_length]; exact hj), ghashB, Nat.div_eq_of_lt hj,
    Nat.add_zero, Nat.mod_eq_of_lt hj]

end PqTlsn.Spec.Gcm
