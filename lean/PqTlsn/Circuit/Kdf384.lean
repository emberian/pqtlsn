import PqTlsn.Circuit.Kdf
import PqTlsn.Circuit.Sha512
import PqTlsn.Spec.Kdf384

/-! # `PqTlsn.Circuit.Kdf384` — SHA-384, HMAC and Expand-Label as calls of `sha512_compress`

The SHA-384 counterpart of `PqTlsn.Circuit.Kdf` (whose byte-string forms, `BsDen` and
well-formedness lemmas it reuses): big-endian 64-bit words of byte forms, 128-byte blocks, the
48-byte digest, `compressP` (one call of the proved `sha512_compress` artifact), absorption,
finishing a hash after a first block, the HMAC key states and HMAC (`hmacP_sound`:
`PqTlsn.Spec.Kdf384.hmac`), and `HKDF-Expand-Label` for `len ≤ 48`. -/

namespace PqTlsn.Circuit.Kdf384

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog
open PqTlsn.Circuit.Kdf (Byte BDen BsDen zeroB constB constBytes BsDen.const BsDen.append BsDen.xorConst BsDen.take
  xorB u8bit eval_congr BytesBelow BytesBelow.mono BytesBelow.append BytesBelow.const BytesBelow.nil
  BytesBelow.xorConst BytesBelow.take BytesBelow.getD labelPrefix hkdfLabel_eq inBytes)
open PqTlsn.Circuit.Sha512 (DWord Den Den8 zeroD constD Den.const DBelow DBelow.const shaCircuit shaInput
  sha512_circuit_eval)
open PqTlsn.Spec.Sha512 (sha512Compress)
open PqTlsn.Spec.Kdf384
open PqTlsn.Spec.Kdf (hkdfLabel)

set_option autoImplicit false

/-! ## Words from bytes and bytes from words -/

theorem beD_bit (b : List UInt8) (i j : Nat) (hj : j < 64) :
    (beD b i).toBitVec.getLsbD j = (b.getD (8 * i + (7 - j / 8)) 0).toBitVec.getLsbD (j % 8) := by
  simp only [beD, UInt64.toBitVec_or, UInt64.toBitVec_shiftLeft, UInt8.toBitVec_toUInt64,
    BitVec.getLsbD_or, BitVec.shiftLeft_eq', BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth]
  have h56 : (UInt64.toBitVec 56 % 64).toNat = 56 := by decide
  have h48 : (UInt64.toBitVec 48 % 64).toNat = 48 := by decide
  have h40 : (UInt64.toBitVec 40 % 64).toNat = 40 := by decide
  have h32 : (UInt64.toBitVec 32 % 64).toNat = 32 := by decide
  have h24 : (UInt64.toBitVec 24 % 64).toNat = 24 := by decide
  have h16 : (UInt64.toBitVec 16 % 64).toNat = 16 := by decide
  have h8 : (UInt64.toBitVec 8 % 64).toNat = 8 := by decide
  rw [h56, h48, h40, h32, h24, h16, h8]
  have : j < 8 ∨ (8 ≤ j ∧ j < 16) ∨ (16 ≤ j ∧ j < 24) ∨ (24 ≤ j ∧ j < 32) ∨ (32 ≤ j ∧ j < 40) ∨ (40 ≤ j ∧ j < 48) ∨ (48 ≤ j ∧ j < 56) ∨ (56 ≤ j ∧ j < 64) := by omega
  rcases this with h | ⟨h1, h2⟩ | ⟨h1, h2⟩ | ⟨h1, h2⟩ | ⟨h1, h2⟩ | ⟨h1, h2⟩ | ⟨h1, h2⟩ | ⟨h1, h2⟩
  · rw [show 7 - j / 8 = 7 by omega, show j % 8 = j - 0 by omega]
    generalize (b.getD (8 * i) 0).toBitVec = a0
    generalize (b.getD (8 * i + 1) 0).toBitVec = a1
    generalize (b.getD (8 * i + 2) 0).toBitVec = a2
    generalize (b.getD (8 * i + 3) 0).toBitVec = a3
    generalize (b.getD (8 * i + 4) 0).toBitVec = a4
    generalize (b.getD (8 * i + 5) 0).toBitVec = a5
    generalize (b.getD (8 * i + 6) 0).toBitVec = a6
    generalize (b.getD (8 * i + 7) 0).toBitVec = a7
    simp [hj, show j < 8 by omega, show j < 16 by omega, show j < 24 by omega, show j < 32 by omega, show j < 40 by omega, show j < 48 by omega, show j < 56 by omega, show j - 8 < 64 by omega, show j - 16 < 64 by omega, show j - 24 < 64 by omega, show j - 32 < 64 by omega, show j - 40 < 64 by omega, show j - 48 < 64 by omega, show j - 56 < 64 by omega]
  · rw [show 7 - j / 8 = 6 by omega, show j % 8 = j - 8 by omega]
    generalize (b.getD (8 * i) 0).toBitVec = a0
    generalize (b.getD (8 * i + 1) 0).toBitVec = a1
    generalize (b.getD (8 * i + 2) 0).toBitVec = a2
    generalize (b.getD (8 * i + 3) 0).toBitVec = a3
    generalize (b.getD (8 * i + 4) 0).toBitVec = a4
    generalize (b.getD (8 * i + 5) 0).toBitVec = a5
    generalize (b.getD (8 * i + 6) 0).toBitVec = a6
    generalize (b.getD (8 * i + 7) 0).toBitVec = a7
    simp [hj, show ¬ j < 8 by omega, show j < 16 by omega, show j < 24 by omega, show j < 32 by omega, show j < 40 by omega, show j < 48 by omega, show j < 56 by omega, show j - 8 < 64 by omega, show j - 16 < 64 by omega, show j - 24 < 64 by omega, show j - 32 < 64 by omega, show j - 40 < 64 by omega, show j - 48 < 64 by omega, show j - 56 < 64 by omega, BitVec.getLsbD_of_ge a7 j (by omega)]
  · rw [show 7 - j / 8 = 5 by omega, show j % 8 = j - 16 by omega]
    generalize (b.getD (8 * i) 0).toBitVec = a0
    generalize (b.getD (8 * i + 1) 0).toBitVec = a1
    generalize (b.getD (8 * i + 2) 0).toBitVec = a2
    generalize (b.getD (8 * i + 3) 0).toBitVec = a3
    generalize (b.getD (8 * i + 4) 0).toBitVec = a4
    generalize (b.getD (8 * i + 5) 0).toBitVec = a5
    generalize (b.getD (8 * i + 6) 0).toBitVec = a6
    generalize (b.getD (8 * i + 7) 0).toBitVec = a7
    simp [hj, show ¬ j < 8 by omega, show ¬ j < 16 by omega, show j < 24 by omega, show j < 32 by omega, show j < 40 by omega, show j < 48 by omega, show j < 56 by omega, show j - 8 < 64 by omega, show j - 16 < 64 by omega, show j - 24 < 64 by omega, show j - 32 < 64 by omega, show j - 40 < 64 by omega, show j - 48 < 64 by omega, show j - 56 < 64 by omega, BitVec.getLsbD_of_ge a7 j (by omega), BitVec.getLsbD_of_ge a6 (j - 8) (by omega)]
  · rw [show 7 - j / 8 = 4 by omega, show j % 8 = j - 24 by omega]
    generalize (b.getD (8 * i) 0).toBitVec = a0
    generalize (b.getD (8 * i + 1) 0).toBitVec = a1
    generalize (b.getD (8 * i + 2) 0).toBitVec = a2
    generalize (b.getD (8 * i + 3) 0).toBitVec = a3
    generalize (b.getD (8 * i + 4) 0).toBitVec = a4
    generalize (b.getD (8 * i + 5) 0).toBitVec = a5
    generalize (b.getD (8 * i + 6) 0).toBitVec = a6
    generalize (b.getD (8 * i + 7) 0).toBitVec = a7
    simp [hj, show ¬ j < 8 by omega, show ¬ j < 16 by omega, show ¬ j < 24 by omega, show j < 32 by omega, show j < 40 by omega, show j < 48 by omega, show j < 56 by omega, show j - 8 < 64 by omega, show j - 16 < 64 by omega, show j - 24 < 64 by omega, show j - 32 < 64 by omega, show j - 40 < 64 by omega, show j - 48 < 64 by omega, show j - 56 < 64 by omega, BitVec.getLsbD_of_ge a7 j (by omega), BitVec.getLsbD_of_ge a6 (j - 8) (by omega), BitVec.getLsbD_of_ge a5 (j - 16) (by omega)]
  · rw [show 7 - j / 8 = 3 by omega, show j % 8 = j - 32 by omega]
    generalize (b.getD (8 * i) 0).toBitVec = a0
    generalize (b.getD (8 * i + 1) 0).toBitVec = a1
    generalize (b.getD (8 * i + 2) 0).toBitVec = a2
    generalize (b.getD (8 * i + 3) 0).toBitVec = a3
    generalize (b.getD (8 * i + 4) 0).toBitVec = a4
    generalize (b.getD (8 * i + 5) 0).toBitVec = a5
    generalize (b.getD (8 * i + 6) 0).toBitVec = a6
    generalize (b.getD (8 * i + 7) 0).toBitVec = a7
    simp [hj, show ¬ j < 8 by omega, show ¬ j < 16 by omega, show ¬ j < 24 by omega, show ¬ j < 32 by omega, show j < 40 by omega, show j < 48 by omega, show j < 56 by omega, show j - 8 < 64 by omega, show j - 16 < 64 by omega, show j - 24 < 64 by omega, show j - 32 < 64 by omega, show j - 40 < 64 by omega, show j - 48 < 64 by omega, show j - 56 < 64 by omega, BitVec.getLsbD_of_ge a7 j (by omega), BitVec.getLsbD_of_ge a6 (j - 8) (by omega), BitVec.getLsbD_of_ge a5 (j - 16) (by omega), BitVec.getLsbD_of_ge a4 (j - 24) (by omega)]
  · rw [show 7 - j / 8 = 2 by omega, show j % 8 = j - 40 by omega]
    generalize (b.getD (8 * i) 0).toBitVec = a0
    generalize (b.getD (8 * i + 1) 0).toBitVec = a1
    generalize (b.getD (8 * i + 2) 0).toBitVec = a2
    generalize (b.getD (8 * i + 3) 0).toBitVec = a3
    generalize (b.getD (8 * i + 4) 0).toBitVec = a4
    generalize (b.getD (8 * i + 5) 0).toBitVec = a5
    generalize (b.getD (8 * i + 6) 0).toBitVec = a6
    generalize (b.getD (8 * i + 7) 0).toBitVec = a7
    simp [hj, show ¬ j < 8 by omega, show ¬ j < 16 by omega, show ¬ j < 24 by omega, show ¬ j < 32 by omega, show ¬ j < 40 by omega, show j < 48 by omega, show j < 56 by omega, show j - 8 < 64 by omega, show j - 16 < 64 by omega, show j - 24 < 64 by omega, show j - 32 < 64 by omega, show j - 40 < 64 by omega, show j - 48 < 64 by omega, show j - 56 < 64 by omega, BitVec.getLsbD_of_ge a7 j (by omega), BitVec.getLsbD_of_ge a6 (j - 8) (by omega), BitVec.getLsbD_of_ge a5 (j - 16) (by omega), BitVec.getLsbD_of_ge a4 (j - 24) (by omega), BitVec.getLsbD_of_ge a3 (j - 32) (by omega)]
  · rw [show 7 - j / 8 = 1 by omega, show j % 8 = j - 48 by omega]
    generalize (b.getD (8 * i) 0).toBitVec = a0
    generalize (b.getD (8 * i + 1) 0).toBitVec = a1
    generalize (b.getD (8 * i + 2) 0).toBitVec = a2
    generalize (b.getD (8 * i + 3) 0).toBitVec = a3
    generalize (b.getD (8 * i + 4) 0).toBitVec = a4
    generalize (b.getD (8 * i + 5) 0).toBitVec = a5
    generalize (b.getD (8 * i + 6) 0).toBitVec = a6
    generalize (b.getD (8 * i + 7) 0).toBitVec = a7
    simp [hj, show ¬ j < 8 by omega, show ¬ j < 16 by omega, show ¬ j < 24 by omega, show ¬ j < 32 by omega, show ¬ j < 40 by omega, show ¬ j < 48 by omega, show j < 56 by omega, show j - 8 < 64 by omega, show j - 16 < 64 by omega, show j - 24 < 64 by omega, show j - 32 < 64 by omega, show j - 40 < 64 by omega, show j - 48 < 64 by omega, show j - 56 < 64 by omega, BitVec.getLsbD_of_ge a7 j (by omega), BitVec.getLsbD_of_ge a6 (j - 8) (by omega), BitVec.getLsbD_of_ge a5 (j - 16) (by omega), BitVec.getLsbD_of_ge a4 (j - 24) (by omega), BitVec.getLsbD_of_ge a3 (j - 32) (by omega), BitVec.getLsbD_of_ge a2 (j - 40) (by omega)]
  · rw [show 7 - j / 8 = 0 by omega, show j % 8 = j - 56 by omega, Nat.add_zero]
    generalize (b.getD (8 * i) 0).toBitVec = a0
    generalize (b.getD (8 * i + 1) 0).toBitVec = a1
    generalize (b.getD (8 * i + 2) 0).toBitVec = a2
    generalize (b.getD (8 * i + 3) 0).toBitVec = a3
    generalize (b.getD (8 * i + 4) 0).toBitVec = a4
    generalize (b.getD (8 * i + 5) 0).toBitVec = a5
    generalize (b.getD (8 * i + 6) 0).toBitVec = a6
    generalize (b.getD (8 * i + 7) 0).toBitVec = a7
    simp [hj, show ¬ j < 8 by omega, show ¬ j < 16 by omega, show ¬ j < 24 by omega, show ¬ j < 32 by omega, show ¬ j < 40 by omega, show ¬ j < 48 by omega, show ¬ j < 56 by omega, show j - 8 < 64 by omega, show j - 16 < 64 by omega, show j - 24 < 64 by omega, show j - 32 < 64 by omega, show j - 40 < 64 by omega, show j - 48 < 64 by omega, show j - 56 < 64 by omega, BitVec.getLsbD_of_ge a7 j (by omega), BitVec.getLsbD_of_ge a6 (j - 8) (by omega), BitVec.getLsbD_of_ge a5 (j - 16) (by omega), BitVec.getLsbD_of_ge a4 (j - 24) (by omega), BitVec.getLsbD_of_ge a3 (j - 32) (by omega), BitVec.getLsbD_of_ge a2 (j - 40) (by omega), BitVec.getLsbD_of_ge a1 (j - 48) (by omega)]

theorem digest_bit (H : Vector UInt64 8) (i : Nat) (hi : i < 48) (b : Nat) (hb : b < 8) :
    ((digestBytes H).getD i 0).toBitVec.getLsbD b = H[i / 8].toBitVec.getLsbD (8 * (7 - i % 8) + b) := by
  have h8 : i / 8 < 8 := by omega
  simp only [digestBytes, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hi,
    Option.map_some, Option.getD_some, getElem!_pos H (i / 8) h8]
  rw [u8bit _ _ hb, Nat.testBit_div_two_pow, Nat.add_comm b]; rfl

/-! ## Byte strings of forms -/

/-- Word `i` of byte forms, big-endian. -/
def beDW (xs : List Byte) (i : Nat) : DWord :=
  Vector.ofFn fun j => (xs.getD (8 * i + (7 - j.val / 8)) zeroB)[j.val % 8]'(Nat.mod_lt _ (by decide))

def blockW (xs : List Byte) (k : Nat) : Vector DWord 16 := Vector.ofFn fun i => beDW xs (16 * k + i.val)

/-- The 48 digest bytes of a chaining value of forms (its first six words). -/
def digestW (h : Vector DWord 8) : List Byte :=
  (List.range 48).map fun i => Vector.ofFn fun b : Fin 8 =>
    (h.toList.getD (i / 8) zeroD)[8 * (7 - i % 8) + b.val]'(by omega)

theorem BsDen.word {w : Nat → Bool} {xs : List Byte} {bs : List UInt8} (h : BsDen w xs bs) (i : Nat) :
    Den w (beDW xs i) (beD bs i) := fun j hj => by
  simp only [beDW, Vector.getElem_ofFn]
  rw [beD_bit _ _ _ hj]
  by_cases hk : 8 * i + (7 - j / 8) < xs.length
  · exact h.2 _ hk _ (Nat.mod_lt _ (by decide))
  · rw [List.getD_eq_getElem?_getD, List.getElem?_eq_none (by omega), List.getD_eq_getElem?_getD,
      List.getElem?_eq_none (by rw [← h.1]; omega)]
    simp [zeroB]

theorem BsDen.block {w : Nat → Bool} {xs : List Byte} {bs : List UInt8} (h : BsDen w xs bs) (k : Nat) :
    ∀ (j : Nat) (hj : j < 16), Den w (blockW xs k)[j] (blockOf bs k)[j] := fun j hj => by
  simp only [blockW, blockOf, Vector.getElem_ofFn]; exact BsDen.word h _

theorem BsDen.digest {w : Nat → Bool} {h : Vector DWord 8} {H : Vector UInt64 8} (hh : Den8 w h H) :
    BsDen w (digestW h) (digestBytes H) := by
  refine ⟨by simp [digestW, digestBytes], fun i hi => ?_⟩
  have hi' : i < 48 := by simpa [digestW] using hi
  intro b hb
  rw [digest_bit H i hi' b hb]
  have e : (digestW h).getD i zeroB =
      Vector.ofFn fun c : Fin 8 => (h[i / 8]'(by omega))[8 * (7 - i % 8) + c.val]'(by omega) := by
    simp only [digestW]
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by simp; omega), Option.getD_some]
    simp only [List.getElem_map, List.getElem_range]
    congr 1; funext c
    have : h.toList.getD (i / 8) zeroD = h[i / 8]'(by omega) := by
      simp [List.getD_eq_getElem?_getD, show i / 8 < 8 by omega]
    simp only [this]
  rw [e, Vector.getElem_ofFn]
  exact hh (i / 8) (by omega) _ (by omega)

/-! ## The compression call -/

/-- One call of `sha512_compress`. -/
def compressP (h : Vector DWord 8) (m : Vector DWord 16) : PB (Vector DWord 8) := do
  let outs ← callP "sha512_compress" shaCircuit ((h.toList ++ m.toList).flatMap fun x => x.toList)
  pure (Vector.ofFn fun i => Vector.ofFn fun j => outs.getD (64 * i.val + j.val) (Lin.const false))

theorem compressP_sound (h : Vector DWord 8) (m : Vector DWord 16) (H : Vector UInt64 8) (M : Vector UInt64 16) :
    PSound (compressP h m) fun w o => Den8 w h H → (∀ (j : Nat) (hj : j < 16), Den w m[j] M[j]) →
      Den8 w o (sha512Compress H M) := by
  unfold compressP
  refine PSound.bind (PSound.call _ _ _) fun outs => PSound.pure _ ?_
  intro w hout hh hm i hi j hj
  simp only [Vector.getElem_ofFn]
  rw [hout (64 * i + j), callValue]
  rw [eval_congr shaCircuit (y := shaInput H M) fun t ht => ?_]
  · exact sha512_circuit_eval H M i hi j hj
  · have ht' : t < 1536 := ht
    have hd := flatMap_getD_vec (h.toList ++ m.toList) zeroD (fun j hj => by simp [zeroD, constD]) (t / 64) (t % 64)
      (Nat.mod_lt _ (by decide))
    rw [show 64 * (t / 64) + t % 64 = t by omega] at hd
    rw [hd]
    simp only [shaInput]
    by_cases h512 : t < 512
    · have : (h.toList ++ m.toList).getD (t / 64) zeroD = h[t / 64]'(by omega) := by
        rw [List.getD_eq_getElem?_getD, List.getElem?_append_left (show t / 64 < h.toList.length by simp; omega),
          Vector.getElem?_toList, getElem?_pos h (t / 64) (by omega), Option.getD_some]
      rw [this]
      simp only [h512, ↓reduceDIte]
      exact hh _ _ _ _
    · have : (h.toList ++ m.toList).getD (t / 64) zeroD = m[(t - 512) / 64]'(by omega) := by
        rw [List.getD_eq_getElem?_getD, List.getElem?_append_right (show h.toList.length ≤ t / 64 by simp; omega)]
        simp [show t / 64 - 8 = (t - 512) / 64 by omega, show (t - 512) / 64 < 16 by omega]
      rw [this]
      have e : t % 64 = (t - 512) % 64 := by omega
      simp only [h512, ht', ↓reduceDIte, e]
      exact hm _ _ _ _

/-! ## Absorbing blocks -/

def absorbP (h : Vector DWord 8) (xs : List Byte) : Nat → PB (Vector DWord 8)
  | 0 => pure h
  | n + 1 => do
    let s ← absorbP h xs n
    compressP s (blockW xs n)

theorem absorbP_sound (h : Vector DWord 8) (xs : List Byte) (H : Vector UInt64 8) (bs : List UInt8) :
    ∀ n, PSound (absorbP h xs n) fun w o => Den8 w h H → BsDen w xs bs → Den8 w o (compressBlocks H bs n)
  | 0 => PSound.pure _ fun _ hh _ => hh
  | n + 1 => by
    refine PSound.bind (absorbP_sound h xs H bs n) fun s =>
      (compressP_sound s (blockW xs n) (compressBlocks H bs n) (blockOf bs n)).mono ?_
    intro w o ho hs hh hx
    exact ho (hs hh hx) (BsDen.block hx n)

/-! ## Hashing after a first block -/

def padRest (m : List UInt8) (T : Nat) : List UInt8 :=
  m ++ [0x80] ++ List.replicate ((239 - T % 128) % 128) 0 ++ be128 (8 * T)

theorem beD_append_left (x r : List UInt8) (hx : x.length = 128) (i : Nat) (hi : i < 16) :
    beD (x ++ r) i = beD x i := by
  simp only [beD, List.getD_eq_getElem?_getD,
    List.getElem?_append_left (show 8 * i < x.length by omega),
    List.getElem?_append_left (show 8 * i + 1 < x.length by omega),
    List.getElem?_append_left (show 8 * i + 2 < x.length by omega),
    List.getElem?_append_left (show 8 * i + 3 < x.length by omega),
    List.getElem?_append_left (show 8 * i + 4 < x.length by omega),
    List.getElem?_append_left (show 8 * i + 5 < x.length by omega),
    List.getElem?_append_left (show 8 * i + 6 < x.length by omega),
    List.getElem?_append_left (show 8 * i + 7 < x.length by omega)]

theorem beD_append_right (x r : List UInt8) (hx : x.length = 128) (i : Nat) :
    beD (x ++ r) (16 + i) = beD r i := by
  simp only [beD, List.getD_eq_getElem?_getD,
    List.getElem?_append_right (show x.length ≤ 8 * (16 + i) by omega),
    List.getElem?_append_right (show x.length ≤ 8 * (16 + i) + 1 by omega),
    List.getElem?_append_right (show x.length ≤ 8 * (16 + i) + 2 by omega),
    List.getElem?_append_right (show x.length ≤ 8 * (16 + i) + 3 by omega),
    List.getElem?_append_right (show x.length ≤ 8 * (16 + i) + 4 by omega),
    List.getElem?_append_right (show x.length ≤ 8 * (16 + i) + 5 by omega),
    List.getElem?_append_right (show x.length ≤ 8 * (16 + i) + 6 by omega),
    List.getElem?_append_right (show x.length ≤ 8 * (16 + i) + 7 by omega), hx]
  rw [show 8 * (16 + i) - 128 = 8 * i by omega, show 8 * (16 + i) + 1 - 128 = 8 * i + 1 by omega, show 8 * (16 + i) + 2 - 128 = 8 * i + 2 by omega, show 8 * (16 + i) + 3 - 128 = 8 * i + 3 by omega, show 8 * (16 + i) + 4 - 128 = 8 * i + 4 by omega, show 8 * (16 + i) + 5 - 128 = 8 * i + 5 by omega, show 8 * (16 + i) + 6 - 128 = 8 * i + 6 by omega, show 8 * (16 + i) + 7 - 128 = 8 * i + 7 by omega]

theorem blockOf_append_zero (x r : List UInt8) (hx : x.length = 128) : blockOf (x ++ r) 0 = blockOf x 0 := by
  apply Vector.ext; intro i hi
  simp only [blockOf, Vector.getElem_ofFn, Nat.mul_zero, Nat.zero_add]
  exact beD_append_left x r hx i hi

theorem blockOf_append_succ (x r : List UInt8) (hx : x.length = 128) (n : Nat) :
    blockOf (x ++ r) (n + 1) = blockOf r n := by
  apply Vector.ext; intro i hi
  simp only [blockOf, Vector.getElem_ofFn]
  rw [show 16 * (n + 1) + i = 16 + (16 * n + i) by omega]
  exact beD_append_right x r hx _

theorem compressBlocks_append (H : Vector UInt64 8) (x r : List UInt8) (hx : x.length = 128) :
    ∀ n, compressBlocks H (x ++ r) (n + 1) = compressBlocks (sha512Compress H (blockOf x 0)) r n
  | 0 => by
    show sha512Compress H (blockOf (x ++ r) 0) = sha512Compress H (blockOf x 0)
    rw [blockOf_append_zero x r hx]
  | n + 1 => by
    show sha512Compress (compressBlocks H (x ++ r) (n + 1)) (blockOf (x ++ r) (n + 1)) =
      sha512Compress (compressBlocks (sha512Compress H (blockOf x 0)) r n) (blockOf r n)
    rw [compressBlocks_append H x r hx n, blockOf_append_succ x r hx n]

theorem sha384_after_block (x m : List UInt8) (hx : x.length = 128) :
    sha384 (x ++ m) = digestBytes (compressBlocks (sha512Compress iv384 (blockOf x 0)) (padRest m (128 + m.length))
      ((padRest m (128 + m.length)).length / 128)) := by
  have hp : pad (x ++ m) = x ++ padRest m (128 + m.length) := by
    simp [pad, padRest, hx, List.append_assoc]
  unfold sha384
  rw [hp, ← compressBlocks_append _ x _ hx]
  congr 2
  simp only [List.length_append, hx]
  omega

theorem sha384_length (m : List UInt8) : (sha384 m).length = 48 := by simp [sha384, digestBytes]

/-! ## HMAC -/

def ivW : Vector DWord 8 := Vector.ofFn fun i => constD iv384[i]

theorem ivW_den (w : Nat → Bool) : Den8 w ivW iv384 := fun i hi => by
  simp only [ivW, Vector.getElem_ofFn]; exact Den.const w _

/-- The key padded to a 128-byte block, as in `PqTlsn.Spec.Kdf384.hmac`. -/
def kpad (key : List UInt8) : List UInt8 := key ++ List.replicate (128 - key.length) 0

structure HKey where
  inner : Vector DWord 8
  outer : Vector DWord 8

def HKeyDen (w : Nat → Bool) (k : HKey) (key : List UInt8) : Prop :=
  Den8 w k.inner (sha512Compress iv384 (blockOf ((kpad key).map (· ^^^ 0x36)) 0)) ∧
  Den8 w k.outer (sha512Compress iv384 (blockOf ((kpad key).map (· ^^^ 0x5c)) 0))

def hmacKeyP (key : List Byte) : PB HKey := do
  let k := key ++ constBytes (List.replicate (128 - key.length) 0)
  let i ← compressP ivW (blockW (k.map (xorB · 0x36)) 0)
  let o ← compressP ivW (blockW (k.map (xorB · 0x5c)) 0)
  pure ⟨i, o⟩

theorem hmacKeyP_sound (key : List Byte) (kb : List UInt8) :
    PSound (hmacKeyP key) fun w k => BsDen w key kb → HKeyDen w k kb := by
  unfold hmacKeyP
  refine PSound.bind (compressP_sound _ _ iv384 (blockOf ((kpad kb).map (· ^^^ 0x36)) 0)) fun i => ?_
  refine PSound.bind (compressP_sound _ _ iv384 (blockOf ((kpad kb).map (· ^^^ 0x5c)) 0)) fun o =>
    PSound.pure _ ?_
  intro w ho hi hk
  have hpad : BsDen w (key ++ constBytes (List.replicate (128 - key.length) 0)) (kpad kb) := by
    have := hk.append (BsDen.const w (List.replicate (128 - key.length) 0))
    simpa [kpad, hk.1] using this
  exact ⟨hi (ivW_den w) (BsDen.block (hpad.xorConst 0x36) 0), ho (ivW_den w) (BsDen.block (hpad.xorConst 0x5c) 0)⟩

def tailPad (T : Nat) : List UInt8 := [0x80] ++ List.replicate ((239 - T % 128) % 128) 0 ++ be128 (8 * T)

def finishP (s : Vector DWord 8) (m : List Byte) : PB (List Byte) := do
  let tail := m ++ constBytes (tailPad (128 + m.length))
  let o ← absorbP s tail (tail.length / 128)
  pure (digestW o)

theorem finishP_sound (s : Vector DWord 8) (m : List Byte) (x mb : List UInt8) (hx : x.length = 128) :
    PSound (finishP s m) fun w d => Den8 w s (sha512Compress iv384 (blockOf x 0)) → BsDen w m mb →
      BsDen w d (sha384 (x ++ mb)) := by
  unfold finishP
  refine PSound.bind (absorbP_sound _ _ (sha512Compress iv384 (blockOf x 0)) (padRest mb (128 + mb.length)) _)
    fun o => PSound.pure _ ?_
  intro w ho hs hm
  have ht : BsDen w (m ++ constBytes (tailPad (128 + m.length))) (padRest mb (128 + mb.length)) := by
    have := hm.append (BsDen.const w (tailPad (128 + m.length)))
    simpa [padRest, tailPad, hm.1, List.append_assoc] using this
  rw [sha384_after_block x mb hx, ← ht.1]
  exact BsDen.digest (ho hs ht)

def hmacP (k : HKey) (msg : List Byte) : PB (List Byte) := do
  let inner ← finishP k.inner msg
  finishP k.outer inner

theorem kpad_length (key : List UInt8) (h : key.length ≤ 128) : (kpad key).length = 128 := by
  simp [kpad]; omega

theorem hmacP_sound (k : HKey) (msg : List Byte) (key m : List UInt8) (hkey : key.length ≤ 128) :
    PSound (hmacP k msg) fun w d => HKeyDen w k key → BsDen w msg m → BsDen w d (hmac key m) := by
  unfold hmacP
  have hl : ∀ c : UInt8, ((kpad key).map (· ^^^ c)).length = 128 := fun c => by simp [kpad_length key hkey]
  refine PSound.bind (finishP_sound _ _ _ m (hl 0x36)) fun inner => ?_
  refine (finishP_sound _ _ _ (sha384 ((kpad key).map (· ^^^ 0x36) ++ m)) (hl 0x5c)).mono ?_
  intro w d hd hi hk hm
  exact hd hk.2 (hi hk.1 hm)

/-- `HKDF-Expand-Label(Secret, label, ctx, len)` for `len ≤ 48`. -/
def expandLabelP (k : HKey) (label : String) (ctx : List Byte) (len : Nat) : PB (List Byte) := do
  let t ← hmacP k (constBytes (labelPrefix len label ctx.length) ++ ctx ++ constBytes [1])
  pure (t.take len)

theorem expandLabelP_sound (k : HKey) (label : String) (ctx : List Byte) (len : Nat) (secret c : List UInt8)
    (hs : secret.length ≤ 128) :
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

theorem hmac_length (key m : List UInt8) : (hmac key m).length = 48 := by simp [hmac, sha384_length]
theorem deriveSecret_length (s : List UInt8) (l : String) (h : List UInt8) : (deriveSecret s l h).length = 48 := by
  simp [deriveSecret, expandLabel, hkdfExpand1, hmac_length]
theorem hkdfExtract_length (s i : List UInt8) : (hkdfExtract s i).length = 48 := hmac_length _ _
theorem earlyDerived_length : earlyDerived.length = 48 := deriveSecret_length _ _ _

/-! ## Well-formedness -/

def StateBelow (k : Nat) (h : Vector DWord 8) : Prop := ∀ (i : Nat) (hi : i < 8), DBelow k h[i]

theorem StateBelow.mono {k k' : Nat} {h : Vector DWord 8} (hh : StateBelow k h) (hk : k ≤ k') : StateBelow k' h :=
  fun i hi => VBelow.mono (hh i hi) hk

theorem ivW_below (k : Nat) : StateBelow k ivW := fun i hi => by
  simp only [ivW, Vector.getElem_ofFn]; exact DBelow.const k _

theorem block_below {k : Nat} {xs : List Byte} (h : BytesBelow k xs) (n : Nat) :
    ∀ (j : Nat) (hj : j < 16), DBelow k (blockW xs n)[j] := fun j hj i hi => by
  simp only [blockW, beDW, Vector.getElem_ofFn]
  exact h.getD _ _ _

theorem digest_below {k : Nat} {h : Vector DWord 8} (hh : StateBelow k h) : BytesBelow k (digestW h) :=
  fun x hx i hi => by
    simp only [digestW, List.mem_map, List.mem_range] at hx
    obtain ⟨j, hj, rfl⟩ := hx
    simp only [Vector.getElem_ofFn]
    have : h.toList.getD (j / 8) zeroD = h[j / 8]'(by omega) := by
      simp [List.getD_eq_getElem?_getD, show j / 8 < 8 by omega]
    simp only [this]
    exact hh _ _ _ _

theorem pfresh_compressP {h : Vector DWord 8} {m : Vector DWord 16} {k : Nat} (hh : StateBelow k h)
    (hm : ∀ (j : Nat) (hj : j < 16), DBelow k m[j]) :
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
    cases hg : outs[64 * i + j]? with
    | none => rfl
    | some o => exact Lin.below_mono (houts o (List.mem_of_getElem? hg)) hn'

theorem pfresh_absorbP {h : Vector DWord 8} {xs : List Byte} {k : Nat} (hh : StateBelow k h)
    (hx : BytesBelow k xs) : ∀ n, PFresh (absorbP h xs n) k fun m o => StateBelow m o
  | 0 => PFresh.pure _ fun _ hn => hh.mono hn
  | n + 1 => PFresh.bind (pfresh_absorbP hh hx n) fun s m hkm hs =>
      pfresh_compressP hs (block_below (hx.mono hkm) n)

theorem pfresh_finishP {s : Vector DWord 8} {m : List Byte} {k : Nat} (hs : StateBelow k s)
    (hm : BytesBelow k m) : PFresh (finishP s m) k fun n d => BytesBelow n d := by
  unfold finishP
  exact PFresh.bind (pfresh_absorbP hs (hm.append (BytesBelow.const k _)) _) fun o n _ ho =>
    PFresh.pure _ fun n' hn' => digest_below (ho.mono hn')

def HKeyBelow (k : Nat) (h : HKey) : Prop := StateBelow k h.inner ∧ StateBelow k h.outer

theorem HKeyBelow.mono {k k' : Nat} {h : HKey} (hh : HKeyBelow k h) (hk : k ≤ k') : HKeyBelow k' h :=
  ⟨hh.1.mono hk, hh.2.mono hk⟩

theorem pfresh_hmacKeyP {key : List Byte} {k : Nat} (hk : BytesBelow k key) :
    PFresh (hmacKeyP key) k fun n h => HKeyBelow n h := by
  unfold hmacKeyP
  have hpad := hk.append (BytesBelow.const k (List.replicate (128 - key.length) 0))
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

end PqTlsn.Circuit.Kdf384
