import PqTlsn.Circuit.Hybrid
import PqTlsn.Circuit.KeySchedule

/-! # `PqTlsn.Circuit.HybridH1` — stage H1 of the opened-inner-state key schedule, X25519MLKEM768

As `KeySchedule.h1Prog` for the hybrid group: from the rounded ML-KEM shares, `H(ek)` and the
parties' X25519 shares (at `shareBits k n + 256 + 255 p + j`), the program outputs
`IV1(HS) ‖ IV2(HS)` for `HS = HKDF-Extract(Derive-Secret(Early, "derived", ""), K ‖ le32(Σ u_p mod p))`
(`hybridH1_eval`). The later stages (H2, Open, A1, A2) do not depend on the group. -/

namespace PqTlsn.Circuit.HybridH1

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Kdf PqTlsn.Circuit.Handshake
open PqTlsn.Circuit.Hybrid
open PqTlsn.Circuit.KeySchedule (keyLins keyBits BitsDen BitsDen.key StateBelow.lins stateBits_length)
open PqTlsn.Circuit.Arith (p25519)
open PqTlsn.Spec.Kdf PqTlsn.Spec.Keccak

set_option autoImplicit false
set_option maxRecDepth 8000

def uBase1 (k n : Nat) : Nat := shareBits k n + 256

def hybridH1P (k n : Nat) : PB (List Lin) := do
  let ms ← forP (decodeP k n) (List.range 256)
  let m : List Byte := (List.range 32).map fun t => Vector.ofFn fun b : Fin 8 => ms.getD (8 * t + b.val) (Lin.const false)
  let K ← gP (m ++ inBytes (ekBase k n) 32 ++ constBytes ([0x06] ++ List.replicate 6 0 ++ [0x80]))
  let acc ← usumP (uBase1 k n) n
  let salt ← hmacKeyP (constBytes earlyDerived)
  let hs ← hmacP salt (K ++ ssBytes acc)
  let hk ← hmacKeyP hs
  pure (keyLins hk)

def hybridH1Spec (m ekh : List UInt8) (U : Nat) : List Bool :=
  keyBits (hkdfExtract earlyDerived ((sha3_512 (m ++ ekh)).take 32 ++ le32 U))

theorem hybridH1P_sound (k n : Nat) (rs : Nat → Nat → Nat) (us : Nat → Nat) (hus : ∀ p, p ≤ n → us p < p25519)
    (ekh : List UInt8) (hekh : ekh.length = 32) :
    PSound (hybridH1P k n) fun w o =>
      (∀ p, p ≤ n → ∀ i, i < 256 → ∀ j, j < k + 2 → w (shareWire k p i j) = (rs p i).testBit j) →
      (∀ q, q ≤ n → ∀ j, j < 255 → w (uBase1 k n + 255 * q + j) = (us q).testBit j) →
      BsDen w (inBytes (ekBase k n) 32) ekh →
      BitsDen w o (hybridH1Spec (msgOf k n rs) ekh (Decode.psum us (n + 1) % p25519)) := by
  unfold hybridH1P
  have hmsg : (msgOf k n rs ++ ekh).length ≤ 70 := by simp [msgOf, hekh]
  let U := Decode.psum us (n + 1) % p25519
  let K := (sha3_512 (msgOf k n rs ++ ekh)).take 32
  let HS := hkdfExtract earlyDerived (K ++ le32 U)
  refine PSound.bind (PSound.forP _ (fun i w o => (∀ p, p ≤ n → ∀ j, j < k + 2 →
    w (shareWire k p i j) = (rs p i).testBit j) → o.val w = mbit k n rs i) (decodeP_sound k n · rs) _) fun ms => ?_
  refine PSound.bind (gP_sound _ (msgOf k n rs ++ ekh) hmsg) fun Kf => ?_
  refine PSound.bind (usumP_sound (uBase1 k n) n us hus n (Nat.le_refl _)) fun acc => ?_
  refine PSound.bind (hmacKeyP_sound _ earlyDerived) fun salt => ?_
  refine PSound.bind (hmacP_sound salt (Kf ++ ssBytes acc) earlyDerived (K ++ le32 U) (by rw [earlyDerived_length]; omega))
    fun hs => ?_
  refine PSound.bind (hmacKeyP_sound hs HS) fun hk => PSound.pure _ ?_
  intro w hhk hhs hsalt hacc hK hms hw hu hekhw
  have hm : BsDen w ((List.range 32).map fun t => Vector.ofFn fun b : Fin 8 => ms.getD (8 * t + b.val) (Lin.const false))
      (msgOf k n rs) := by
    refine ⟨by simp [msgOf], fun t ht => ?_⟩
    have ht' : t < 32 := by simpa using ht
    intro c hc
    simp only [List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range ht', Option.map_some,
      Option.getD_some, Vector.getElem_ofFn, msgOf]
    rw [byteOf_bit _ _ hc]
    have := hms.2 (8 * t + c) (by simp; omega) (Lin.const false)
    simp only [List.getElem_range] at this
    exact this fun p hp j hj => hw p hp _ (by omega) j hj
  have hblk := (hm.append hekhw).append (BsDen.const w ([0x06] ++ List.replicate 6 0 ++ [0x80]))
  have hl : (msgOf k n rs ++ ekh).length = 64 := by simp [msgOf, hekh]
  have e : sha3_512Block (msgOf k n rs ++ ekh) = msgOf k n rs ++ ekh ++ ([0x06] ++ List.replicate 6 0 ++ [0x80]) := by
    simp [sha3_512Block, hl, List.append_assoc]
  rw [← e] at hblk
  have hU : U < 2 ^ 255 := Nat.lt_of_lt_of_le (Nat.mod_lt _ (by decide)) (Nat.sub_le _ _)
  have kss := ssBytes_den w acc U hacc.1 hU (hacc.2 hu)
  exact BitsDen.key (hhk (hhs (hsalt (BsDen.const w earlyDerived)) ((hK hblk).append kss)))

def hybridH1Inputs (k n : Nat) : Nat := uBase1 k n + 255 * (n + 1)

theorem pfresh_hybridH1P (k n : Nat) : PFresh (hybridH1P k n) (hybridH1Inputs k n) fun m o => ∀ l ∈ o, l.below m = true := by
  unfold hybridH1P hybridH1Inputs
  have h8 : 8 * ekBase k n = shareBits k n := by unfold ekBase shareBits; rw [← Nat.mul_assoc, ← Nat.mul_assoc]
  refine PFresh.bind (pfresh_forP _ (fun m o => o.below m = true) (fun _ _ _ h hb => Lin.below_mono hb h) _
    fun i hi => (pfresh_decodeP k n i (List.mem_range.mp hi)).weaken (by unfold uBase1; omega)) fun ms n1 h1 hms => ?_
  have hm : BytesBelow n1 ((List.range 32).map fun t => Vector.ofFn fun b : Fin 8 =>
      ms.getD (8 * t + b.val) (Lin.const false)) := fun x hx c hc => by
    simp only [List.mem_map, List.mem_range] at hx
    obtain ⟨t, _, rfl⟩ := hx
    simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
    cases hg : ms[8 * t + c]? with
    | none => rfl
    | some y => exact hms y (List.mem_of_getElem? hg)
  have hek := inBytes_below (ekBase k n) 32 n1 (by unfold uBase1 at h1; omega)
  refine PFresh.bind (pfresh_gP ((hm.append hek).append (BytesBelow.const _ _))) fun K n2 h2 hK => ?_
  refine PFresh.bind ((pfresh_usumP (uBase1 k n) n n (Nat.le_refl _)).weaken (show uBase1 k n + 255 * (n + 1) ≤ n2 by omega))
    fun acc n3 h3 hacc => ?_
  have hss : BytesBelow n3 (ssBytes acc) := fun x hx c hc => by
    simp only [ssBytes, List.mem_map, List.mem_range] at hx
    obtain ⟨t, _, rfl⟩ := hx
    simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
    cases hg : acc[8 * t + c]? with
    | none => rfl
    | some y => exact hacc y (List.mem_of_getElem? hg)
  refine PFresh.bind (pfresh_hmacKeyP (BytesBelow.const _ _)) fun salt n4 h4 hsalt => ?_
  refine PFresh.bind (pfresh_hmacP hsalt (((hK.mono h3).append hss).mono h4)) fun hs n5 h5 hhs => ?_
  refine PFresh.bind (pfresh_hmacKeyP hhs) fun hk n6 h6 hhk => PFresh.pure _ fun n7 h7 l hl => ?_
  simp only [keyLins, List.mem_append] at hl
  rcases hl with hl | hl
  · exact Lin.below_mono (StateBelow.lins hhk.1 l hl) h7
  · exact Lin.below_mono (StateBelow.lins hhk.2 l hl) h7

def hybridH1Prog (k n : Nat) : Prog := program (hybridH1Inputs k n) (hybridH1P k n) id

theorem hybridH1Prog_wf (k n : Nat) : (hybridH1Prog k n).Wf = true := PFresh.wf (pfresh_hybridH1P k n) _

/-- The input bits: shares, `H(ek)`, then the X25519 shares, 255 bits each. -/
def hybridH1Input (k n : Nat) (rs : Nat → Nat → Nat) (ekh : List UInt8) (us : Nat → Nat) (t : Nat) : Bool :=
  if t < uBase1 k n then hsInput k n rs ekh [] t else (us ((t - uBase1 k n) / 255)).testBit ((t - uBase1 k n) % 255)

/-- **Hybrid H1.** Evaluating `hybridH1Prog k n` from the rounded ML-KEM shares, `H(ek)` and the
X25519 shares `us p < 2^255 - 19`, the outputs are `IV1(HS) ‖ IV2(HS)` (word `i` bit `j` of each at
`32 i + j`) for `HS = HKDF-Extract(Derive-Secret(Early, "derived", ""), K ‖ le32((Σ us p) mod p))`. -/
theorem hybridH1_eval (k n : Nat) (rs : Nat → Nat → Nat) (us : Nat → Nat) (hus : ∀ p, p ≤ n → us p < p25519)
    (ekh : List UInt8) (hekh : ekh.length = 32) :
    ∀ t, t < 512 →
      ((hybridH1Prog k n).outputs.getD t (Lin.const false)).val ((hybridH1Prog k n).eval (hybridH1Input k n rs ekh us)) =
        (hybridH1Spec (msgOf k n rs) ekh (Decode.psum us (n + 1) % p25519)).getD t false := by
  intro t ht
  let w := (hybridH1Prog k n).eval (hybridH1Input k n rs ekh us)
  have hin : ∀ t, t < hybridH1Inputs k n → w t = hybridH1Input k n rs ekh us t :=
    fun t ht => (hybridH1Prog k n).eval_input (hybridH1Prog_wf k n) _ t ht
  have h8 : 8 * ekBase k n = shareBits k n := by unfold ekBase shareBits; rw [← Nat.mul_assoc, ← Nat.mul_assoc]
  have hsw : ∀ t, t < uBase1 k n → w t = hsInput k n rs ekh [] t := fun t ht => by
    rw [hin t (by unfold hybridH1Inputs; omega)]; simp [hybridH1Input, ht]
  have hshares : ∀ p, p ≤ n → ∀ i, i < 256 → ∀ j, j < k + 2 → w (shareWire k p i j) = (rs p i).testBit j :=
    fun p hp i' hi' j hj => by
      have hlt := shareWire_lt k n p i' j hp hi' hj
      rw [hsw _ (by unfold uBase1; omega)]
      simp only [hsInput]
      rw [if_pos hlt]
      simp only [shareWire]
      have e1 : ((256 * p + i') * (k + 2) + j) / (k + 2) = 256 * p + i' := by
        rw [Nat.add_comm, Nat.add_mul_div_right _ _ (by omega), Nat.div_eq_of_lt hj, Nat.zero_add]
      have e2 : ((256 * p + i') * (k + 2) + j) % (k + 2) = j := by
        rw [Nat.add_comm, Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt hj]
      rw [e1, e2, show (256 * p + i') / 256 = p by omega, show (256 * p + i') % 256 = i' by omega]
  have hek := inBytes_den w (ekBase k n) ekh fun j hj c hc => by
    rw [hsw _ (by unfold uBase1; omega)]
    simp only [hsInput, show ¬ 8 * (ekBase k n + j) + c < shareBits k n by omega, ↓reduceIte, Kdf.bytesInput,
      show (8 * (ekBase k n + j) + c - shareBits k n) / 8 = j by omega,
      show (8 * (ekBase k n + j) + c - shareBits k n) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_left (by simpa using hj)]
  have hu : ∀ q, q ≤ n → ∀ j, j < 255 → w (uBase1 k n + 255 * q + j) = (us q).testBit j := fun q hq j hj => by
    rw [hin _ (by unfold hybridH1Inputs; have : 255 * q + j < 255 * (n + 1) := by omega
                  omega)]
    simp only [hybridH1Input, show ¬ uBase1 k n + 255 * q + j < uBase1 k n by omega, ↓reduceIte,
      show (uBase1 k n + 255 * q + j - uBase1 k n) / 255 = q by omega,
      show (uBase1 k n + 255 * q + j - uBase1 k n) % 255 = j by omega]
  rw [hekh] at hek
  have h := (hybridH1P_sound k n rs us hus ekh hekh).program _ _ w ((hybridH1Prog k n).eval_sat (hybridH1Prog_wf k n) _)
    hshares hu hek
  show (((hybridH1P k n).run (hybridH1Inputs k n)).val.getD t (Lin.const false)).val w = _
  exact h.2 t (by rw [h.1]; simpa [hybridH1Spec, keyBits, stateBits_length] using ht)

end PqTlsn.Circuit.HybridH1
