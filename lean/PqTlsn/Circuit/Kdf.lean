import PqTlsn.Circuit.Prog
import PqTlsn.Circuit.Sha256
import PqTlsn.Spec.Kdf

/-! # `PqTlsn.Circuit.Kdf` — SHA-256, HMAC and HKDF as programs of compression calls

Byte strings are lists of byte forms (`Byte`: 8 forms, least significant bit first, as the
engines lay bytes out). Every SHA-256 compression is a call of the emitted `sha256_compress`
circuit (`compressP`), whose theorem `sha256_circuit_eval` turns the call into
`sha256Compress`; padding, the HMAC pads and the TLS labels are constant forms, and byte/word
reordering is free. The theorems state that the programs compute `PqTlsn.Spec.Kdf`'s RFC
functions on the bytes their inputs hold. -/

namespace PqTlsn.Circuit.Kdf

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog
open PqTlsn.Circuit.Sha256 (shaCircuit shaInput sha256_circuit_eval Denotes8 zeroW)
open PqTlsn.Spec.Sha256 (sha256Compress shaH0)
open PqTlsn.Spec.Kdf (beWord blockOf be64 pad compressBlocks digestBytes sha256 hmac hkdfExtract
  hkdfExpand1 hkdfLabel expandLabel deriveSecret)

set_option autoImplicit false

abbrev Byte := Vector Lin 8

/-- The forms of `x` evaluate to the bits of `v`. -/
def BDen (w : Nat → Bool) (x : Byte) (v : UInt8) : Prop :=
  ∀ (i : Nat) (h : i < 8), x[i].val w = v.toBitVec.getLsbD i

def zeroB : Byte := Vector.replicate 8 (Lin.const false)

/-- Byte forms denoting a byte string. -/
def BsDen (w : Nat → Bool) (xs : List Byte) (bs : List UInt8) : Prop :=
  xs.length = bs.length ∧ ∀ (i : Nat), i < xs.length → BDen w (xs.getD i zeroB) (bs.getD i 0)

def constB (v : UInt8) : Byte := Vector.ofFn fun i => Lin.const (v.toBitVec.getLsbD i)

theorem BDen.const (w : Nat → Bool) (v : UInt8) : BDen w (constB v) v := fun i h => by
  simp [constB, BitVec.getLsbD_eq_getElem h]

theorem BDen.zero (w : Nat → Bool) : BDen w zeroB 0 := fun i h => by simp [zeroB]

/-! ## Words from bytes and bytes from words -/

theorem beWord_bit (b : List UInt8) (i j : Nat) (hj : j < 32) :
    (beWord b i).toBitVec.getLsbD j = (b.getD (4 * i + (3 - j / 8)) 0).toBitVec.getLsbD (j % 8) := by
  simp only [beWord, UInt32.toBitVec_or, UInt32.toBitVec_shiftLeft, UInt8.toBitVec_toUInt32,
    BitVec.getLsbD_or, BitVec.shiftLeft_eq', BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth]
  have h24 : (UInt32.toBitVec 24 % 32).toNat = 24 := by decide
  have h16 : (UInt32.toBitVec 16 % 32).toNat = 16 := by decide
  have h8 : (UInt32.toBitVec 8 % 32).toNat = 8 := by decide
  rw [h24, h16, h8]
  have : j < 8 ∨ (8 ≤ j ∧ j < 16) ∨ (16 ≤ j ∧ j < 24) ∨ (24 ≤ j ∧ j < 32) := by omega
  rcases this with h | ⟨h1, h2⟩ | ⟨h1, h2⟩ | ⟨h1, h2⟩
  · rw [show 3 - j / 8 = 3 by omega, show j % 8 = j by omega]
    generalize (b.getD (4 * i) 0).toBitVec = a0
    generalize (b.getD (4 * i + 1) 0).toBitVec = a1
    generalize (b.getD (4 * i + 2) 0).toBitVec = a2
    generalize (b.getD (4 * i + 3) 0).toBitVec = a3
    simp [hj, h, show j < 24 by omega, show j < 16 by omega]
  · rw [show 3 - j / 8 = 2 by omega, show j % 8 = j - 8 by omega]
    generalize (b.getD (4 * i) 0).toBitVec = a0
    generalize (b.getD (4 * i + 1) 0).toBitVec = a1
    generalize (b.getD (4 * i + 2) 0).toBitVec = a2
    generalize (b.getD (4 * i + 3) 0).toBitVec = a3
    simp [hj, show j < 24 by omega, show j < 16 by omega, show ¬ j < 8 by omega, show j - 8 < 32 by omega,
      BitVec.getLsbD_of_ge a3 j (by omega)]
  · rw [show 3 - j / 8 = 1 by omega, show j % 8 = j - 16 by omega]
    generalize (b.getD (4 * i) 0).toBitVec = a0
    generalize (b.getD (4 * i + 1) 0).toBitVec = a1
    generalize (b.getD (4 * i + 2) 0).toBitVec = a2
    generalize (b.getD (4 * i + 3) 0).toBitVec = a3
    simp [hj, show j < 24 by omega, show ¬ j < 16 by omega, show ¬ j < 8 by omega, show j - 8 < 32 by omega,
      show j - 16 < 32 by omega, BitVec.getLsbD_of_ge a3 j (by omega), BitVec.getLsbD_of_ge a2 (j - 8) (by omega)]
  · rw [show 3 - j / 8 = 0 by omega, show j % 8 = j - 24 by omega, Nat.add_zero]
    generalize (b.getD (4 * i) 0).toBitVec = a0
    generalize (b.getD (4 * i + 1) 0).toBitVec = a1
    generalize (b.getD (4 * i + 2) 0).toBitVec = a2
    generalize (b.getD (4 * i + 3) 0).toBitVec = a3
    simp [hj, show ¬ j < 24 by omega, show ¬ j < 16 by omega, show ¬ j < 8 by omega, show j - 8 < 32 by omega,
      show j - 16 < 32 by omega, show j - 24 < 32 by omega, BitVec.getLsbD_of_ge a3 j (by omega),
      BitVec.getLsbD_of_ge a2 (j - 8) (by omega), BitVec.getLsbD_of_ge a1 (j - 16) (by omega)]

theorem u8bit (n b : Nat) (hb : b < 8) : (UInt8.ofNat n).toBitVec.getLsbD b = n.testBit b := by
  have : (UInt8.ofNat n).toBitVec = BitVec.ofNat 8 n := rfl
  rw [this, BitVec.getLsbD_ofNat]; simp [hb]

theorem digest_bit (H : Vector UInt32 8) (i : Nat) (hi : i < 32) (b : Nat) (hb : b < 8) :
    ((digestBytes H).getD i 0).toBitVec.getLsbD b = H[i / 4].toBitVec.getLsbD (8 * (3 - i % 4) + b) := by
  have h4 : i / 4 < 8 := by omega
  simp only [digestBytes, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hi,
    Option.map_some, Option.getD_some, getElem!_pos H (i / 4) h4]
  rw [u8bit _ _ hb, Nat.testBit_div_two_pow, Nat.add_comm b]; rfl

/-! ## Byte strings of forms -/

section Bytes
variable {w : Nat → Bool}

def constBytes (bs : List UInt8) : List Byte := bs.map constB

theorem BsDen.const (w : Nat → Bool) (bs : List UInt8) : BsDen w (constBytes bs) bs := by
  refine ⟨by simp [constBytes], fun i hi => ?_⟩
  have hi' : i < bs.length := by simpa [constBytes] using hi
  simp only [constBytes, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_eq_getElem hi',
    Option.map_some, Option.getD_some]
  exact BDen.const w _

theorem BsDen.append {xs ys : List Byte} {bs cs : List UInt8} (h₁ : BsDen w xs bs) (h₂ : BsDen w ys cs) :
    BsDen w (xs ++ ys) (bs ++ cs) := by
  refine ⟨by simp [h₁.1, h₂.1], fun i hi => ?_⟩
  simp only [List.getD_eq_getElem?_getD]
  by_cases h : i < xs.length
  · rw [List.getElem?_append_left h, List.getElem?_append_left (h₁.1 ▸ h)]
    have := h₁.2 i h; simpa [List.getD_eq_getElem?_getD] using this
  · rw [List.getElem?_append_right (by omega), List.getElem?_append_right (by rw [← h₁.1]; omega), ← h₁.1]
    have := h₂.2 (i - xs.length) (by simp at hi; omega); simpa [List.getD_eq_getElem?_getD] using this

/-- A byte XORed with a constant. -/
def xorB (x : Byte) (c : UInt8) : Byte := Vector.ofFn fun i => x[i].add (Lin.const (c.toBitVec.getLsbD i))

theorem BsDen.xorConst {xs : List Byte} {bs : List UInt8} (h : BsDen w xs bs) (c : UInt8) :
    BsDen w (xs.map (xorB · c)) (bs.map (· ^^^ c)) := by
  refine ⟨by simp [h.1], fun i hi => ?_⟩
  have hi' : i < xs.length := by simpa using hi
  have hb : i < bs.length := h.1 ▸ hi'
  have := h.2 i hi'
  simp only [List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_eq_getElem hi',
    List.getElem?_eq_getElem hb, Option.map_some, Option.getD_some] at this ⊢
  intro j hj
  simp [xorB, this j hj, UInt8.toBitVec_xor, BitVec.getLsbD_eq_getElem hj]

theorem BsDen.take {xs : List Byte} {bs : List UInt8} (h : BsDen w xs bs) (n : Nat) :
    BsDen w (xs.take n) (bs.take n) := by
  refine ⟨by simp [h.1], fun i hi => ?_⟩
  simp only [List.length_take] at hi
  have hi' : i < xs.length := by omega
  have := h.2 i hi'
  simp only [List.getD_eq_getElem?_getD, List.getElem?_take, show i < n by omega, ite_true] at this ⊢
  exact this

end Bytes

/-! ## Words, blocks and digests -/

/-- Word `i` of byte forms, big-endian. -/
def beWordW (xs : List Byte) (i : Nat) : Word :=
  Vector.ofFn fun j => (xs.getD (4 * i + (3 - j.val / 8)) zeroB)[j.val % 8]'(Nat.mod_lt _ (by decide))

def blockW (xs : List Byte) (k : Nat) : Vector Word 16 := Vector.ofFn fun i => beWordW xs (16 * k + i.val)

/-- The 32 digest bytes of a chaining value of forms. -/
def digestW (h : Vector Word 8) : List Byte :=
  (List.range 32).map fun i => Vector.ofFn fun b : Fin 8 =>
    (h.toList.getD (i / 4) zeroW)[8 * (3 - i % 4) + b.val]'(by omega)

theorem BsDen.word {w : Nat → Bool} {xs : List Byte} {bs : List UInt8} (h : BsDen w xs bs) (i : Nat) :
    Denotes w (beWordW xs i) (beWord bs i) := fun j hj => by
  simp only [beWordW, Vector.getElem_ofFn]
  rw [beWord_bit _ _ _ hj]
  by_cases hk : 4 * i + (3 - j / 8) < xs.length
  · exact h.2 _ hk _ (Nat.mod_lt _ (by decide))
  · rw [List.getD_eq_getElem?_getD, List.getElem?_eq_none (by omega), List.getD_eq_getElem?_getD,
      List.getElem?_eq_none (by rw [← h.1]; omega)]
    simp [zeroB]

theorem BsDen.block {w : Nat → Bool} {xs : List Byte} {bs : List UInt8} (h : BsDen w xs bs) (k : Nat) :
    ∀ (j : Nat) (hj : j < 16), Denotes w (blockW xs k)[j] (blockOf bs k)[j] := fun j hj => by
  simp only [blockW, blockOf, Vector.getElem_ofFn]; exact h.word _

theorem BsDen.digest {w : Nat → Bool} {h : Vector Word 8} {H : Vector UInt32 8} (hh : Denotes8 w h H) :
    BsDen w (digestW h) (digestBytes H) := by
  refine ⟨by simp [digestW, digestBytes], fun i hi => ?_⟩
  have hi' : i < 32 := by simpa [digestW] using hi
  intro b hb
  rw [digest_bit H i hi' b hb]
  have e : (digestW h).getD i zeroB =
      Vector.ofFn fun c : Fin 8 => (h[i / 4]'(by omega))[8 * (3 - i % 4) + c.val]'(by omega) := by
    simp only [digestW]
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by simp; omega), Option.getD_some]
    simp only [List.getElem_map, List.getElem_range]
    congr 1; funext c
    have : h.toList.getD (i / 4) zeroW = h[i / 4]'(by omega) := by
      simp [List.getD_eq_getElem?_getD, show i / 4 < 8 by omega]
    simp only [this]
  rw [e, Vector.getElem_ofFn]
  exact hh (i / 4) (by omega) _ (by omega)

/-! ## The compression call -/

theorem eval_congr (C : Circuit) {x y : Nat → Bool} (h : ∀ i, i < C.inputs → x i = y i) :
    C.eval x = C.eval y := by
  unfold Circuit.eval
  congr 1
  funext i
  split
  · exact h i (by assumption)
  · rfl

/-- One call of `sha256_compress`. -/
def compressP (h : Vector Word 8) (m : Vector Word 16) : PB (Vector Word 8) := do
  let outs ← callP "sha256_compress" shaCircuit ((h.toList ++ m.toList).flatMap fun x => x.toList)
  pure (Vector.ofFn fun i => Vector.ofFn fun j => outs.getD (32 * i.val + j.val) (Lin.const false))

theorem compressP_sound (h : Vector Word 8) (m : Vector Word 16) (H : Vector UInt32 8) (M : Vector UInt32 16) :
    PSound (compressP h m) fun w o => Denotes8 w h H → (∀ (j : Nat) (hj : j < 16), Denotes w m[j] M[j]) →
      Denotes8 w o (sha256Compress H M) := by
  unfold compressP
  refine PSound.bind (PSound.call _ _ _) fun outs => PSound.pure _ ?_
  intro w hout hh hm i hi j hj
  simp only [Vector.getElem_ofFn]
  rw [hout (32 * i + j), callValue]
  rw [eval_congr shaCircuit (y := shaInput H M) fun t ht => ?_]
  · exact sha256_circuit_eval H M i hi j hj
  · have ht' : t < 768 := ht
    have hd := flatMap_getD_vec (h.toList ++ m.toList) zeroW (fun j hj => by simp [zeroW, constW]) (t / 32) (t % 32)
      (Nat.mod_lt _ (by decide))
    rw [show 32 * (t / 32) + t % 32 = t by omega] at hd
    rw [hd]
    simp only [shaInput]
    by_cases h256 : t < 256
    · have : (h.toList ++ m.toList).getD (t / 32) zeroW = h[t / 32]'(by omega) := by
        rw [List.getD_eq_getElem?_getD, List.getElem?_append_left (show t / 32 < h.toList.length by simp; omega),
          Vector.getElem?_toList, getElem?_pos h (t / 32) (by omega), Option.getD_some]
      rw [this]
      simp only [h256, ↓reduceDIte]
      exact hh _ _ _ _
    · have : (h.toList ++ m.toList).getD (t / 32) zeroW = m[(t - 256) / 32]'(by omega) := by
        rw [List.getD_eq_getElem?_getD, List.getElem?_append_right (show h.toList.length ≤ t / 32 by simp; omega)]
        simp [show t / 32 - 8 = (t - 256) / 32 by omega, show (t - 256) / 32 < 16 by omega]
      rw [this]
      have e : t % 32 = (t - 256) % 32 := by omega
      simp only [h256, ht', ↓reduceDIte, e]
      exact hm _ _ _ _

/-! ## Absorbing blocks -/

def absorbP (h : Vector Word 8) (xs : List Byte) : Nat → PB (Vector Word 8)
  | 0 => pure h
  | n + 1 => do
    let s ← absorbP h xs n
    compressP s (blockW xs n)

theorem absorbP_sound (h : Vector Word 8) (xs : List Byte) (H : Vector UInt32 8) (bs : List UInt8) :
    ∀ n, PSound (absorbP h xs n) fun w o => Denotes8 w h H → BsDen w xs bs → Denotes8 w o (compressBlocks H bs n)
  | 0 => PSound.pure _ fun _ hh _ => hh
  | n + 1 => by
    refine PSound.bind (absorbP_sound h xs H bs n) fun s =>
      (compressP_sound s (blockW xs n) (compressBlocks H bs n) (blockOf bs n)).mono ?_
    intro w o ho hs hh hx
    exact ho (hs hh hx) (hx.block n)

/-! ## Specification lemmas: hashing after a first block -/

/-- The padded rest of a message whose total length is `T`. -/
def padRest (m : List UInt8) (T : Nat) : List UInt8 :=
  m ++ [0x80] ++ List.replicate ((119 - T % 64) % 64) 0 ++ be64 (8 * T)

theorem beWord_append_left (x r : List UInt8) (hx : x.length = 64) (i : Nat) (hi : i < 16) :
    beWord (x ++ r) i = beWord x i := by
  simp only [beWord, List.getD_eq_getElem?_getD, List.getElem?_append_left (show 4 * i < x.length by omega),
    List.getElem?_append_left (show 4 * i + 1 < x.length by omega),
    List.getElem?_append_left (show 4 * i + 2 < x.length by omega),
    List.getElem?_append_left (show 4 * i + 3 < x.length by omega)]

theorem beWord_append_right (x r : List UInt8) (hx : x.length = 64) (i : Nat) :
    beWord (x ++ r) (16 + i) = beWord r i := by
  simp only [beWord, List.getD_eq_getElem?_getD, List.getElem?_append_right (show x.length ≤ 4 * (16 + i) by omega),
    List.getElem?_append_right (show x.length ≤ 4 * (16 + i) + 1 by omega),
    List.getElem?_append_right (show x.length ≤ 4 * (16 + i) + 2 by omega),
    List.getElem?_append_right (show x.length ≤ 4 * (16 + i) + 3 by omega), hx]
  rw [show 4 * (16 + i) - 64 = 4 * i by omega, show 4 * (16 + i) + 1 - 64 = 4 * i + 1 by omega,
    show 4 * (16 + i) + 2 - 64 = 4 * i + 2 by omega, show 4 * (16 + i) + 3 - 64 = 4 * i + 3 by omega]

theorem blockOf_append_zero (x r : List UInt8) (hx : x.length = 64) : blockOf (x ++ r) 0 = blockOf x 0 := by
  apply Vector.ext; intro i hi
  simp only [blockOf, Vector.getElem_ofFn, Nat.mul_zero, Nat.zero_add]
  exact beWord_append_left x r hx i hi

theorem blockOf_append_succ (x r : List UInt8) (hx : x.length = 64) (n : Nat) :
    blockOf (x ++ r) (n + 1) = blockOf r n := by
  apply Vector.ext; intro i hi
  simp only [blockOf, Vector.getElem_ofFn]
  rw [show 16 * (n + 1) + i = 16 + (16 * n + i) by omega]
  exact beWord_append_right x r hx _

theorem compressBlocks_append (H : Vector UInt32 8) (x r : List UInt8) (hx : x.length = 64) :
    ∀ n, compressBlocks H (x ++ r) (n + 1) = compressBlocks (sha256Compress H (blockOf x 0)) r n
  | 0 => by
    show sha256Compress H (blockOf (x ++ r) 0) = sha256Compress H (blockOf x 0)
    rw [blockOf_append_zero x r hx]
  | n + 1 => by
    show sha256Compress (compressBlocks H (x ++ r) (n + 1)) (blockOf (x ++ r) (n + 1)) =
      sha256Compress (compressBlocks (sha256Compress H (blockOf x 0)) r n) (blockOf r n)
    rw [compressBlocks_append H x r hx n, blockOf_append_succ x r hx n]

/-- SHA-256 of a message whose first block `x` is already compressed into `S`. -/
theorem sha256_after_block (x m : List UInt8) (hx : x.length = 64) :
    sha256 (x ++ m) = digestBytes (compressBlocks (sha256Compress shaH0 (blockOf x 0)) (padRest m (64 + m.length))
      ((padRest m (64 + m.length)).length / 64)) := by
  have hp : pad (x ++ m) = x ++ padRest m (64 + m.length) := by
    simp [pad, padRest, hx, List.append_assoc]
  unfold sha256
  rw [hp, ← compressBlocks_append _ x _ hx]
  congr 2
  simp only [List.length_append, hx]
  omega

theorem sha256_length (m : List UInt8) : (sha256 m).length = 32 := by simp [sha256, digestBytes]

/-! ## HMAC -/

/-- The SHA-256 initial value as constant forms. -/
def ivW : Vector Word 8 := Vector.ofFn fun i => constW shaH0[i]

theorem ivW_den (w : Nat → Bool) : Denotes8 w ivW shaH0 := fun i hi => by
  simp only [ivW, Vector.getElem_ofFn]; exact Denotes.const w _

/-- The key padded to a block, as in `PqTlsn.Spec.Kdf.hmac`. -/
def kpad (key : List UInt8) : List UInt8 := key ++ List.replicate (64 - key.length) 0

/-- The two keyed chaining values, computed once per key. -/
structure HKey where
  inner : Vector Word 8
  outer : Vector Word 8

/-- `k` holds the keyed chaining values of `key`. -/
def HKeyDen (w : Nat → Bool) (k : HKey) (key : List UInt8) : Prop :=
  Denotes8 w k.inner (sha256Compress shaH0 (blockOf ((kpad key).map (· ^^^ 0x36)) 0)) ∧
  Denotes8 w k.outer (sha256Compress shaH0 (blockOf ((kpad key).map (· ^^^ 0x5c)) 0))

def hmacKeyP (key : List Byte) : PB HKey := do
  let k := key ++ constBytes (List.replicate (64 - key.length) 0)
  let i ← compressP ivW (blockW (k.map (xorB · 0x36)) 0)
  let o ← compressP ivW (blockW (k.map (xorB · 0x5c)) 0)
  pure ⟨i, o⟩

theorem hmacKeyP_sound (key : List Byte) (kb : List UInt8) :
    PSound (hmacKeyP key) fun w k => BsDen w key kb → HKeyDen w k kb := by
  unfold hmacKeyP
  refine PSound.bind (compressP_sound _ _ shaH0 (blockOf ((kpad kb).map (· ^^^ 0x36)) 0)) fun i => ?_
  refine PSound.bind (compressP_sound _ _ shaH0 (blockOf ((kpad kb).map (· ^^^ 0x5c)) 0)) fun o =>
    PSound.pure _ ?_
  intro w ho hi hk
  have hpad : BsDen w (key ++ constBytes (List.replicate (64 - key.length) 0)) (kpad kb) := by
    have := hk.append (BsDen.const w (List.replicate (64 - key.length) 0))
    simpa [kpad, hk.1] using this
  exact ⟨hi (ivW_den w) ((hpad.xorConst 0x36).block 0), ho (ivW_den w) ((hpad.xorConst 0x5c).block 0)⟩

/-- The padding of the rest of a message of total length `T` after its bytes. -/
def tailPad (T : Nat) : List UInt8 := [0x80] ++ List.replicate ((119 - T % 64) % 64) 0 ++ be64 (8 * T)

/-- Hash the rest `m` of a message whose first block is in the chaining value `s`. -/
def finishP (s : Vector Word 8) (m : List Byte) : PB (List Byte) := do
  let tail := m ++ constBytes (tailPad (64 + m.length))
  let o ← absorbP s tail (tail.length / 64)
  pure (digestW o)

theorem finishP_sound (s : Vector Word 8) (m : List Byte) (x mb : List UInt8) (hx : x.length = 64) :
    PSound (finishP s m) fun w d => Denotes8 w s (sha256Compress shaH0 (blockOf x 0)) → BsDen w m mb →
      BsDen w d (sha256 (x ++ mb)) := by
  unfold finishP
  refine PSound.bind (absorbP_sound _ _ (sha256Compress shaH0 (blockOf x 0)) (padRest mb (64 + mb.length)) _)
    fun o => PSound.pure _ ?_
  intro w ho hs hm
  have ht : BsDen w (m ++ constBytes (tailPad (64 + m.length))) (padRest mb (64 + mb.length)) := by
    have := hm.append (BsDen.const w (tailPad (64 + m.length)))
    simpa [padRest, tailPad, hm.1, List.append_assoc] using this
  rw [sha256_after_block x mb hx, ← ht.1]
  exact BsDen.digest (ho hs ht)

def hmacP (k : HKey) (msg : List Byte) : PB (List Byte) := do
  let inner ← finishP k.inner msg
  finishP k.outer inner

theorem kpad_length (key : List UInt8) (h : key.length ≤ 64) : (kpad key).length = 64 := by
  simp [kpad]; omega

theorem hmacP_sound (k : HKey) (msg : List Byte) (key m : List UInt8) (hkey : key.length ≤ 64) :
    PSound (hmacP k msg) fun w d => HKeyDen w k key → BsDen w msg m → BsDen w d (hmac key m) := by
  unfold hmacP
  have hl : ∀ c : UInt8, ((kpad key).map (· ^^^ c)).length = 64 := fun c => by simp [kpad_length key hkey]
  refine PSound.bind (finishP_sound _ _ _ m (hl 0x36)) fun inner => ?_
  refine (finishP_sound _ _ _ (sha256 ((kpad key).map (· ^^^ 0x36) ++ m)) (hl 0x5c)).mono ?_
  intro w d hd hi hk hm
  exact hd hk.2 (hi hk.1 hm)

/-! ## HKDF and the TLS 1.3 labels -/

/-- `HkdfLabel` without its context. -/
def labelPrefix (len : Nat) (label : String) (ctxLen : Nat) : List UInt8 :=
  [UInt8.ofNat (len / 256), UInt8.ofNat len, UInt8.ofNat (6 + label.toUTF8.toList.length)] ++
    "tls13 ".toUTF8.toList ++ label.toUTF8.toList ++ [UInt8.ofNat ctxLen]

theorem hkdfLabel_eq (len : Nat) (label : String) (ctx : List UInt8) :
    hkdfLabel len label.toUTF8.toList ctx = labelPrefix len label ctx.length ++ ctx := by
  simp [hkdfLabel, labelPrefix, List.append_assoc]

/-- `HKDF-Expand-Label(Secret, label, ctx, len)` for `len ≤ 32`, the secret given by its keyed
chaining values. -/
def expandLabelP (k : HKey) (label : String) (ctx : List Byte) (len : Nat) : PB (List Byte) := do
  let t ← hmacP k (constBytes (labelPrefix len label ctx.length) ++ ctx ++ constBytes [1])
  pure (t.take len)

theorem expandLabelP_sound (k : HKey) (label : String) (ctx : List Byte) (len : Nat) (secret c : List UInt8)
    (hs : secret.length ≤ 64) :
    PSound (expandLabelP k label ctx len) fun w d => HKeyDen w k secret → BsDen w ctx c →
      BsDen w d (expandLabel secret label c len) := by
  unfold expandLabelP
  refine PSound.bind (hmacP_sound _ _ secret (hkdfLabel len label.toUTF8.toList c ++ [1]) hs) fun t =>
    PSound.pure _ ?_
  intro w ht hk hc
  have hi : BsDen w (constBytes (labelPrefix len label ctx.length) ++ ctx ++ constBytes [1])
      (hkdfLabel len label.toUTF8.toList c ++ [1]) := by
    rw [hkdfLabel_eq, hc.1]
    exact ((BsDen.const w _).append hc).append (BsDen.const w _)
  exact (ht hk hi).take len

/-! ## The application-key stage (SHA-256 suites) -/

/-- The input bytes `base .. base + n - 1`: byte `i` bit `b` at wire `8 (base + i) + b`. -/
def inBytes (base n : Nat) : List Byte :=
  (List.range n).map fun i => Vector.ofFn fun b : Fin 8 => Lin.wire (8 * (base + i) + b.val)

/-- From the master secret (input bytes `0 .. 31`) and the transcript hash through the server
`Finished` (bytes `32 .. 63`): `CATS_0 ‖ SATS_0 ‖ key ‖ iv`. -/
def appKeysP : PB (List Byte) := do
  let mk ← hmacKeyP (inBytes 0 32)
  let cats ← expandLabelP mk "c ap traffic" (inBytes 32 32) 32
  let sats ← expandLabelP mk "s ap traffic" (inBytes 32 32) 32
  let ck ← hmacKeyP cats
  let key ← expandLabelP ck "key" [] 32
  let iv ← expandLabelP ck "iv" [] 12
  pure (cats ++ sats ++ key ++ iv)

/-- RFC 8446 §7.1 and §7.3: `client_application_traffic_secret_0`,
`server_application_traffic_secret_0`, and the client write key and IV (32 and 12 bytes). -/
def appKeysSpec (ms hh : List UInt8) : List UInt8 :=
  let cats := deriveSecret ms "c ap traffic" hh
  cats ++ deriveSecret ms "s ap traffic" hh ++ expandLabel cats "key" [] 32 ++ expandLabel cats "iv" [] 12

theorem appKeysP_sound (ms hh : List UInt8) (hms : ms.length = 32) :
    PSound appKeysP fun w d => BsDen w (inBytes 0 32) ms → BsDen w (inBytes 32 32) hh →
      BsDen w d (appKeysSpec ms hh) := by
  unfold appKeysP
  have hcats : (deriveSecret ms "c ap traffic" hh).length ≤ 64 := by
    simp [deriveSecret, expandLabel, hkdfExpand1, hmac, sha256_length]
  refine PSound.bind (hmacKeyP_sound _ ms) fun mk => ?_
  refine PSound.bind (expandLabelP_sound mk "c ap traffic" _ 32 ms hh (by omega)) fun cats => ?_
  refine PSound.bind (expandLabelP_sound mk "s ap traffic" _ 32 ms hh (by omega)) fun sats => ?_
  refine PSound.bind (hmacKeyP_sound cats (deriveSecret ms "c ap traffic" hh)) fun ck => ?_
  refine PSound.bind (expandLabelP_sound ck "key" [] 32 _ [] hcats) fun key => ?_
  refine PSound.bind (expandLabelP_sound ck "iv" [] 12 _ [] hcats) fun iv => PSound.pure _ ?_
  intro w hiv hkey hck hsats hcats' hmk hm hh'
  have k := hmk hm
  have c := hcats' k hh'
  have ck := hck c
  have e : BsDen w ([] : List Byte) ([] : List UInt8) := ⟨rfl, fun i hi => absurd hi (Nat.not_lt_zero _)⟩
  exact ((c.append (hsats k hh')).append (hkey ck e)).append (hiv ck e)

/-! ## Well-formedness -/

section Wf

/-- Every form of every byte reads wires below `k`. -/
def BytesBelow (k : Nat) (xs : List Byte) : Prop := ∀ x ∈ xs, ∀ (i : Nat) (h : i < 8), x[i].below k = true

theorem BytesBelow.mono {k k' : Nat} {xs : List Byte} (h : BytesBelow k xs) (hk : k ≤ k') : BytesBelow k' xs :=
  fun x hx i hi => Lin.below_mono (h x hx i hi) hk

theorem BytesBelow.append {k : Nat} {xs ys : List Byte} (h₁ : BytesBelow k xs) (h₂ : BytesBelow k ys) :
    BytesBelow k (xs ++ ys) := fun x hx => (List.mem_append.mp hx).elim (h₁ x) (h₂ x)

theorem BytesBelow.const (k : Nat) (bs : List UInt8) : BytesBelow k (constBytes bs) := fun x hx i hi => by
  simp only [constBytes, List.mem_map] at hx
  obtain ⟨b, _, rfl⟩ := hx
  simp [constB]

theorem BytesBelow.nil (k : Nat) : BytesBelow k [] := fun _ hx => absurd hx List.not_mem_nil

theorem BytesBelow.xorConst {k : Nat} {xs : List Byte} (h : BytesBelow k xs) (c : UInt8) :
    BytesBelow k (xs.map (xorB · c)) := fun x hx i hi => by
  simp only [List.mem_map] at hx
  obtain ⟨y, hy, rfl⟩ := hx
  simp only [xorB, Vector.getElem_ofFn]
  exact Lin.below_add (h y hy i hi) rfl

theorem BytesBelow.take {k : Nat} {xs : List Byte} (h : BytesBelow k xs) (n : Nat) : BytesBelow k (xs.take n) :=
  fun x hx => h x (List.mem_of_mem_take hx)

theorem BytesBelow.getD {k : Nat} {xs : List Byte} (h : BytesBelow k xs) (j : Nat) :
    ∀ (i : Nat) (hi : i < 8), (xs.getD j zeroB)[i].below k = true := fun i hi => by
  rcases Nat.lt_or_ge j xs.length with hj | hj
  · simp only [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hj, Option.getD_some]
    exact h _ (List.getElem_mem hj) i hi
  · simp [List.getD_eq_getElem?_getD, List.getElem?_eq_none hj, zeroB]

theorem block_below {k : Nat} {xs : List Byte} (h : BytesBelow k xs) (n : Nat) :
    ∀ (j : Nat) (hj : j < 16), WordBelow k (blockW xs n)[j] := fun j hj i hi => by
  simp only [blockW, beWordW, Vector.getElem_ofFn]
  exact h.getD _ _ _

def StateBelow (k : Nat) (h : Vector Word 8) : Prop := ∀ (i : Nat) (hi : i < 8), WordBelow k h[i]

theorem StateBelow.mono {k k' : Nat} {h : Vector Word 8} (hh : StateBelow k h) (hk : k ≤ k') : StateBelow k' h :=
  fun i hi => (hh i hi).mono hk

theorem ivW_below (k : Nat) : StateBelow k ivW := fun i hi => by
  simp only [ivW, Vector.getElem_ofFn]; exact WordBelow.const k _

theorem digest_below {k : Nat} {h : Vector Word 8} (hh : StateBelow k h) : BytesBelow k (digestW h) :=
  fun x hx i hi => by
    simp only [digestW, List.mem_map, List.mem_range] at hx
    obtain ⟨j, hj, rfl⟩ := hx
    simp only [Vector.getElem_ofFn]
    have : h.toList.getD (j / 4) zeroW = h[j / 4]'(by omega) := by
      simp [List.getD_eq_getElem?_getD, show j / 4 < 8 by omega]
    simp only [this]
    exact hh _ _ _ _

theorem pfresh_compressP {h : Vector Word 8} {m : Vector Word 16} {k : Nat} (hh : StateBelow k h)
    (hm : ∀ (j : Nat) (hj : j < 16), WordBelow k m[j]) :
    PFresh (compressP h m) k fun n o => StateBelow n o := by
  unfold compressP
  refine PFresh.bind (PFresh.call _ _ fun l hl => ?_) fun outs n _ houts => PFresh.pure _ fun n' hn' i hi j hj => ?_
  · simp only [List.mem_flatMap, List.mem_append] at hl
    obtain ⟨x, hx, hl⟩ := hl
    rcases hx with hx | hx
    · obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp hx
      obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp hl
      exact hh i (by simpa using hi) j (by simpa using hj)
    · obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp hx
      obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp hl
      simp only [Vector.getElem_toList]
      exact hm i (by simpa using hi) j (by simpa using hj)
  · simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
    cases hg : outs[32 * i + j]? with
    | none => rfl
    | some o => exact Lin.below_mono (houts o (List.mem_of_getElem? hg)) hn'

theorem pfresh_absorbP {h : Vector Word 8} {xs : List Byte} {k : Nat} (hh : StateBelow k h)
    (hx : BytesBelow k xs) : ∀ n, PFresh (absorbP h xs n) k fun m o => StateBelow m o
  | 0 => PFresh.pure _ fun _ hn => hh.mono hn
  | n + 1 => PFresh.bind (pfresh_absorbP hh hx n) fun s m hkm hs =>
      pfresh_compressP hs (block_below (hx.mono hkm) n)

theorem pfresh_finishP {s : Vector Word 8} {m : List Byte} {k : Nat} (hs : StateBelow k s)
    (hm : BytesBelow k m) : PFresh (finishP s m) k fun n d => BytesBelow n d := by
  unfold finishP
  exact PFresh.bind (pfresh_absorbP hs (hm.append (BytesBelow.const k _)) _) fun o n _ ho =>
    PFresh.pure _ fun n' hn' => digest_below (ho.mono hn')

def HKeyBelow (k : Nat) (h : HKey) : Prop := StateBelow k h.inner ∧ StateBelow k h.outer

theorem pfresh_hmacKeyP {key : List Byte} {k : Nat} (hk : BytesBelow k key) :
    PFresh (hmacKeyP key) k fun n h => HKeyBelow n h := by
  unfold hmacKeyP
  have hpad := hk.append (BytesBelow.const k (List.replicate (64 - key.length) 0))
  refine PFresh.bind (pfresh_compressP (ivW_below k) (block_below (hpad.xorConst 0x36) 0)) fun i n hkn hi => ?_
  refine PFresh.bind (pfresh_compressP (ivW_below n) (block_below ((hpad.xorConst 0x5c).mono hkn) 0))
    fun o n' hnn' ho => PFresh.pure _ fun n'' hn'' => ⟨(hi.mono hnn').mono hn'', ho.mono hn''⟩

theorem pfresh_hmacP {h : HKey} {msg : List Byte} {k : Nat} (hh : HKeyBelow k h) (hm : BytesBelow k msg) :
    PFresh (hmacP h msg) k fun n d => BytesBelow n d := by
  unfold hmacP
  exact PFresh.bind (pfresh_finishP hh.1 hm) fun inner n hkn hi => pfresh_finishP (hh.2.mono hkn) hi

theorem pfresh_expandLabelP {h : HKey} {ctx : List Byte} {k : Nat} (hh : HKeyBelow k h) (hc : BytesBelow k ctx)
    (label : String) (len : Nat) : PFresh (expandLabelP h label ctx len) k fun n d => BytesBelow n d := by
  unfold expandLabelP
  exact PFresh.bind (pfresh_hmacP hh (((BytesBelow.const k _).append hc).append (BytesBelow.const k _)))
    fun t n _ ht => PFresh.pure _ fun n' hn' => (ht.mono hn').take len

theorem HKeyBelow.mono {k k' : Nat} {h : HKey} (hh : HKeyBelow k h) (hk : k ≤ k') : HKeyBelow k' h :=
  ⟨hh.1.mono hk, hh.2.mono hk⟩

theorem inBytes_below (base n k : Nat) (h : 8 * (base + n) ≤ k) : BytesBelow k (inBytes base n) := fun x hx i hi => by
  simp only [inBytes, List.mem_map, List.mem_range] at hx
  obtain ⟨j, hj, rfl⟩ := hx
  simp [Lin.below, Lin.wire]; omega

theorem pfresh_appKeysP : PFresh appKeysP 512 fun n d => BytesBelow n d := by
  unfold appKeysP
  have hms := inBytes_below 0 32 512 (by decide)
  have hhh := inBytes_below 32 32 512 (by decide)
  refine PFresh.bind (pfresh_hmacKeyP hms) fun mk n1 h1 hmk => ?_
  refine PFresh.bind (pfresh_expandLabelP hmk (hhh.mono h1) _ _) fun cats n2 h2 hcats => ?_
  refine PFresh.bind (pfresh_expandLabelP (hmk.mono h2) ((hhh.mono h1).mono h2) _ _) fun sats n3 h3 hsats => ?_
  refine PFresh.bind (pfresh_hmacKeyP (hcats.mono h3)) fun ck n4 h4 hck => ?_
  refine PFresh.bind (pfresh_expandLabelP hck (BytesBelow.nil _) _ _) fun key n5 h5 hkey => ?_
  refine PFresh.bind (pfresh_expandLabelP (hck.mono h5) (BytesBelow.nil _) _ _) fun iv n6 h6 hiv => ?_
  exact PFresh.pure _ fun n7 h7 =>
    ((((hcats.mono (by omega)).append (hsats.mono (by omega))).append (hkey.mono (by omega))).append (hiv.mono h7))

end Wf

/-! ## The emitted application-key program -/

/-- 512 inputs (master secret, then the transcript hash, byte `i` bit `b` at `8 i + b`), the 108
output bytes `CATS_0 ‖ SATS_0 ‖ key ‖ iv` (byte `i` bit `b` at output `8 i + b`). -/
def appKeysProg : Prog := program 512 appKeysP fun d => d.flatMap fun x => x.toList

theorem appKeysProg_wf : appKeysProg.Wf = true := PFresh.wf pfresh_appKeysP _

/-- The input bits for byte string `bs`: wire `8 i + b` is bit `b` of byte `i`. -/
def bytesInput (bs : List UInt8) (t : Nat) : Bool := (bs.getD (t / 8) 0).toBitVec.getLsbD (t % 8)

theorem inBytes_den (w : Nat → Bool) (base : Nat) (bs : List UInt8)
    (hw : ∀ i, i < bs.length → ∀ b, b < 8 → w (8 * (base + i) + b) = (bs.getD i 0).toBitVec.getLsbD b) :
    BsDen w (inBytes base bs.length) bs := by
  refine ⟨by simp [inBytes], fun i hi => ?_⟩
  have hi' : i < bs.length := by simpa [inBytes] using hi
  intro b hb
  simp only [inBytes, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hi', Option.map_some,
    Option.getD_some, Vector.getElem_ofFn, Lin.val_wire]
  have := hw i hi' b hb
  simpa [List.getD_eq_getElem?_getD] using this

/-- **The emitted application-key program computes RFC 8446's application secrets and keys.**
Evaluating `appKeysProg` (each call replaying `sha256_compress`) from the bits of the master
secret `ms` and the transcript hash `hh`, output `8 i + b` is bit `b` of byte `i` of
`appKeysSpec ms hh = CATS_0 ‖ SATS_0 ‖ key ‖ iv`. -/
theorem appKeys_eval (ms hh : List UInt8) (hms : ms.length = 32) (hhh : hh.length = 32) :
    ∀ (i : Nat) (_ : i < 108) (b : Nat) (_ : b < 8),
      (appKeysProg.outputs.getD (8 * i + b) (Lin.const false)).val (appKeysProg.eval (bytesInput (ms ++ hh))) =
        ((appKeysSpec ms hh).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := appKeysProg.eval (bytesInput (ms ++ hh))
  have hin : ∀ t, t < 512 → w t = bytesInput (ms ++ hh) t := fun t ht => appKeysProg.eval_input appKeysProg_wf _ t ht
  have hm := inBytes_den w 0 ms fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [bytesInput, show (8 * (0 + j) + c) / 8 = j by omega, show (8 * (0 + j) + c) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_left hj]
  have hh' := inBytes_den w 32 hh fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [bytesInput, show (8 * (32 + j) + c) / 8 = 32 + j by omega, show (8 * (32 + j) + c) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_right (show ms.length ≤ 32 + j by omega), hms,
      Nat.add_sub_cancel_left]
  rw [hms] at hm
  rw [hhh] at hh'
  have h := (appKeysP_sound ms hh hms).program 512 _ w (appKeysProg.eval_sat appKeysProg_wf _) hm hh'
  show ((((appKeysP.run 512).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false))).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  exact h.2 i (by rw [h.1]; simpa [appKeysSpec, deriveSecret, expandLabel, hkdfExpand1, hmac, sha256_length] using hi) b hb

end PqTlsn.Circuit.Kdf
