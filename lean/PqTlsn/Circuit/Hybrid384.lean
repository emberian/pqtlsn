import PqTlsn.Circuit.Hybrid
import PqTlsn.Circuit.Stages384

/-! # `PqTlsn.Circuit.Hybrid384` — the X25519MLKEM768 handshake stage on SHA-384 as one program

`PqTlsn.Circuit.Hybrid` with the key schedule of `PqTlsn.Circuit.Stages384`: the shared secret is
`K ‖ le32(Σ u_p mod p)` (`K = SHA3-512(m ‖ H(ek))[..32]`, the X25519 shares summed by the proved
`add_mod_p25519`), and RFC 8446 §7.1 runs on SHA-384, so the transcript hash and the secrets are
48 bytes.

Inputs: the rounded shares as for `hsProg`, then `H(ek)` (32 bytes) and the transcript hash (48
bytes), then party `p`'s 255 bits of `u_p` at `uBase384 k n + 255 p + j`. `hybrid384_eval`
states the outputs are `CHTS ‖ SHTS ‖ MS` of that schedule (`hybrid384Spec`). -/

namespace PqTlsn.Circuit.Hybrid384

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Handshake
open PqTlsn.Circuit.Kdf (Byte BsDen constBytes BsDen.const BsDen.append BytesBelow BytesBelow.mono
  BytesBelow.append BytesBelow.const inBytes inBytes_below inBytes_den zeroB)
open PqTlsn.Circuit.Kdf384
open PqTlsn.Circuit.Hybrid (usumP usumP_sound pfresh_usumP ssBytes ssBytes_den le32)
open PqTlsn.Circuit.Arith (p25519)
open PqTlsn.Spec.Kdf384 PqTlsn.Spec.Keccak

set_option autoImplicit false
set_option maxRecDepth 8000

/-- The first X25519 input wire: after the shares, `H(ek)` and the 48-byte transcript hash. -/
def uBase384 (k n : Nat) : Nat := shareBits k n + 640

def hybrid384P (k n : Nat) : PB (List Byte) := do
  let ms ← forP (decodeP k n) (List.range 256)
  let m : List Byte := (List.range 32).map fun t => Vector.ofFn fun b : Fin 8 => ms.getD (8 * t + b.val) (Lin.const false)
  let K ← gP (m ++ inBytes (ekBase k n) 32 ++ constBytes ([0x06] ++ List.replicate 6 0 ++ [0x80]))
  let acc ← usumP (uBase384 k n) n
  let salt ← hmacKeyP (constBytes earlyDerived)
  let hs ← hmacP salt (K ++ ssBytes acc)
  let hk ← hmacKeyP hs
  let chts ← expandLabelP hk "c hs traffic" (inBytes (ekBase k n + 32) 48) 48
  let shts ← expandLabelP hk "s hs traffic" (inBytes (ekBase k n + 32) 48) 48
  let derived ← expandLabelP hk "derived" (constBytes (sha384 [])) 48
  let dk ← hmacKeyP derived
  let master ← hmacP dk (constBytes (List.replicate 48 0))
  pure (chts ++ shts ++ master)

/-- RFC 8446 §7.1 with SHA-384 on `K ‖ le32 U`: `CHTS ‖ SHTS ‖ master secret`. -/
def hybrid384Spec (m ekh hh : List UInt8) (U : Nat) : List UInt8 :=
  let hs := hkdfExtract earlyDerived ((sha3_512 (m ++ ekh)).take 32 ++ le32 U)
  deriveSecret hs "c hs traffic" hh ++ deriveSecret hs "s hs traffic" hh ++
    hkdfExtract (deriveSecret hs "derived" (sha384 [])) (List.replicate 48 0)

theorem hybrid384P_sound (k n : Nat) (rs : Nat → Nat → Nat) (us : Nat → Nat) (hus : ∀ p, p ≤ n → us p < p25519)
    (ekh hh : List UInt8) (hekh : ekh.length = 32) :
    PSound (hybrid384P k n) fun w d =>
      (∀ p, p ≤ n → ∀ i, i < 256 → ∀ j, j < k + 2 → w (shareWire k p i j) = (rs p i).testBit j) →
      (∀ q, q ≤ n → ∀ j, j < 255 → w (uBase384 k n + 255 * q + j) = (us q).testBit j) →
      BsDen w (inBytes (ekBase k n) 32) ekh → BsDen w (inBytes (ekBase k n + 32) 48) hh →
      BsDen w d (hybrid384Spec (msgOf k n rs) ekh hh (Decode.psum us (n + 1) % p25519)) := by
  unfold hybrid384P
  have hmsg : (msgOf k n rs ++ ekh).length ≤ 70 := by simp [msgOf, hekh]
  let U := Decode.psum us (n + 1) % p25519
  let K := (sha3_512 (msgOf k n rs ++ ekh)).take 32
  let HS := hkdfExtract earlyDerived (K ++ le32 U)
  let D := deriveSecret HS "derived" (sha384 [])
  refine PSound.bind (PSound.forP _ (fun i w o => (∀ p, p ≤ n → ∀ j, j < k + 2 →
    w (shareWire k p i j) = (rs p i).testBit j) → o.val w = mbit k n rs i) (decodeP_sound k n · rs) _) fun ms => ?_
  refine PSound.bind (gP_sound _ (msgOf k n rs ++ ekh) hmsg) fun Kf => ?_
  refine PSound.bind (usumP_sound (uBase384 k n) n us hus n (Nat.le_refl _)) fun acc => ?_
  refine PSound.bind (hmacKeyP_sound _ earlyDerived) fun salt => ?_
  refine PSound.bind (hmacP_sound salt (Kf ++ ssBytes acc) earlyDerived (K ++ le32 U)
    (by rw [Kdf384.earlyDerived_length]; omega)) fun hs => ?_
  refine PSound.bind (hmacKeyP_sound hs HS) fun hk => ?_
  refine PSound.bind (expandLabelP_sound hk "c hs traffic" _ 48 HS hh (by rw [Kdf384.hkdfExtract_length]; omega))
    fun chts => ?_
  refine PSound.bind (expandLabelP_sound hk "s hs traffic" _ 48 HS hh (by rw [Kdf384.hkdfExtract_length]; omega))
    fun shts => ?_
  refine PSound.bind (expandLabelP_sound hk "derived" _ 48 HS (sha384 []) (by rw [Kdf384.hkdfExtract_length]; omega))
    fun derived => ?_
  refine PSound.bind (hmacKeyP_sound derived D) fun dk => ?_
  refine PSound.bind (hmacP_sound dk _ D (List.replicate 48 0) (by rw [Kdf384.deriveSecret_length]; omega))
    fun master => PSound.pure _ ?_
  intro w hmaster hdk hderived hshts hchts hhk hhs hsalt hacc hK hms hw hu hekhw hhw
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
  have kK := hK hblk
  have hU : U < 2 ^ 255 := Nat.lt_of_lt_of_le (Nat.mod_lt _ (by decide)) (Nat.sub_le _ _)
  have kss := ssBytes_den w acc U hacc.1 hU (hacc.2 hu)
  have kHK := hhk (hhs (hsalt (BsDen.const w earlyDerived)) (kK.append kss))
  have kD := hderived kHK (BsDen.const w (sha384 []))
  exact ((hchts kHK hhw).append (hshts kHK hhw)).append (hmaster (hdk kD) (BsDen.const w _))

/-- Number of inputs: shares, `H(ek)`, the transcript hash, the X25519 shares. -/
def hybrid384Inputs (k n : Nat) : Nat := uBase384 k n + 255 * (n + 1)

theorem pfresh_hybrid384P (k n : Nat) : PFresh (hybrid384P k n) (hybrid384Inputs k n) fun m d => BytesBelow m d := by
  unfold hybrid384P hybrid384Inputs
  have h8 : 8 * ekBase k n = shareBits k n := by unfold ekBase shareBits; rw [← Nat.mul_assoc, ← Nat.mul_assoc]
  refine PFresh.bind (pfresh_forP _ (fun m o => o.below m = true) (fun _ _ _ h hb => Lin.below_mono hb h) _
    fun i hi => (pfresh_decodeP k n i (List.mem_range.mp hi)).weaken (by unfold uBase384; omega)) fun ms n1 h1 hms => ?_
  have hm : BytesBelow n1 ((List.range 32).map fun t => Vector.ofFn fun b : Fin 8 =>
      ms.getD (8 * t + b.val) (Lin.const false)) := fun x hx c hc => by
    simp only [List.mem_map, List.mem_range] at hx
    obtain ⟨t, _, rfl⟩ := hx
    simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
    cases hg : ms[8 * t + c]? with
    | none => rfl
    | some y => exact hms y (List.mem_of_getElem? hg)
  have hek := inBytes_below (ekBase k n) 32 n1 (by unfold uBase384 at h1; omega)
  have hhh := inBytes_below (ekBase k n + 32) 48 n1 (by unfold uBase384 at h1; omega)
  refine PFresh.bind (pfresh_gP ((hm.append hek).append (BytesBelow.const _ _))) fun K n2 h2 hK => ?_
  refine PFresh.bind ((pfresh_usumP (uBase384 k n) n n (Nat.le_refl _)).weaken
    (show uBase384 k n + 255 * (n + 1) ≤ n2 by omega)) fun acc n3 h3 hacc => ?_
  have hss : BytesBelow n3 (ssBytes acc) := fun x hx c hc => by
    simp only [ssBytes, List.mem_map, List.mem_range] at hx
    obtain ⟨t, _, rfl⟩ := hx
    simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
    cases hg : acc[8 * t + c]? with
    | none => rfl
    | some y => exact hacc y (List.mem_of_getElem? hg)
  refine PFresh.bind (pfresh_hmacKeyP (BytesBelow.const _ _)) fun salt n4 h4 hsalt => ?_
  refine PFresh.bind (pfresh_hmacP hsalt (((hK.mono h3).append hss).mono h4)) fun hs n5 h5 hhs => ?_
  refine PFresh.bind (pfresh_hmacKeyP hhs) fun hk n6 h6 hhk => ?_
  have hhh6 := hhh.mono (show n1 ≤ n6 by omega)
  refine PFresh.bind (pfresh_expandLabelP hhk hhh6 _ _) fun chts n7 h7 hchts => ?_
  refine PFresh.bind (pfresh_expandLabelP (hhk.mono h7) (hhh6.mono h7) _ _) fun shts n8 h8' hshts => ?_
  refine PFresh.bind (pfresh_expandLabelP ((hhk.mono h7).mono h8') (BytesBelow.const _ _) _ _)
    fun der n9 h9 hder => ?_
  refine PFresh.bind (pfresh_hmacKeyP hder) fun dk n10 h10 hdk => ?_
  refine PFresh.bind (pfresh_hmacP hdk (BytesBelow.const _ _)) fun master n11 h11 hmaster => ?_
  exact PFresh.pure _ fun n12 h12 =>
    ((hchts.mono (by omega)).append (hshts.mono (by omega))).append (hmaster.mono h12)

def hybrid384Prog (k n : Nat) : Prog := program (hybrid384Inputs k n) (hybrid384P k n) fun d => d.flatMap fun x => x.toList

theorem hybrid384Prog_wf (k n : Nat) : (hybrid384Prog k n).Wf = true := PFresh.wf (pfresh_hybrid384P k n) _

/-- The input bits: shares, `H(ek) ‖ hh`, then the X25519 shares, 255 bits each. -/
def hybrid384Input (k n : Nat) (rs : Nat → Nat → Nat) (ekh hh : List UInt8) (us : Nat → Nat) (t : Nat) : Bool :=
  if t < uBase384 k n then hsInput k n rs ekh hh t else (us ((t - uBase384 k n) / 255)).testBit ((t - uBase384 k n) % 255)

/-- **The emitted SHA-384 hybrid handshake program.** Evaluating `hybrid384Prog k n` from the
parties' rounded ML-KEM shares `rs p i`, `H(ek)` (32 bytes), the transcript hash `hh` (48 bytes)
and the parties' X25519 shares `us p < 2^255 - 19`, output `8 i + b` is bit `b` of byte `i` of
`CHTS ‖ SHTS ‖ MS` (RFC 8446 §7.1 with SHA-384) for the shared secret
`K ‖ le32((Σ us p) mod (2^255 - 19))`, `K = SHA3-512(m ‖ H(ek))[..32]`. -/
theorem hybrid384_eval (k n : Nat) (rs : Nat → Nat → Nat) (us : Nat → Nat) (hus : ∀ p, p ≤ n → us p < p25519)
    (ekh hh : List UInt8) (hekh : ekh.length = 32) (hhh : hh.length = 48) :
    ∀ (i : Nat) (_ : i < 144) (b : Nat) (_ : b < 8),
      ((hybrid384Prog k n).outputs.getD (8 * i + b) (Lin.const false)).val
          ((hybrid384Prog k n).eval (hybrid384Input k n rs ekh hh us)) =
        ((hybrid384Spec (msgOf k n rs) ekh hh (Decode.psum us (n + 1) % p25519)).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := (hybrid384Prog k n).eval (hybrid384Input k n rs ekh hh us)
  have hin : ∀ t, t < hybrid384Inputs k n → w t = hybrid384Input k n rs ekh hh us t :=
    fun t ht => (hybrid384Prog k n).eval_input (hybrid384Prog_wf k n) _ t ht
  have h8 : 8 * ekBase k n = shareBits k n := by unfold ekBase shareBits; rw [← Nat.mul_assoc, ← Nat.mul_assoc]
  have hsw : ∀ t, t < uBase384 k n → w t = hsInput k n rs ekh hh t := fun t ht => by
    rw [hin t (by unfold hybrid384Inputs; omega)]; simp [hybrid384Input, ht]
  have hshares : ∀ p, p ≤ n → ∀ i, i < 256 → ∀ j, j < k + 2 → w (shareWire k p i j) = (rs p i).testBit j :=
    fun p hp i' hi' j hj => by
      have hlt := shareWire_lt k n p i' j hp hi' hj
      rw [hsw _ (by unfold uBase384; omega)]
      simp only [hsInput]
      rw [ite_cond_eq_true _ _ (eq_true hlt)]
      simp only [shareWire]
      have e1 : ((256 * p + i') * (k + 2) + j) / (k + 2) = 256 * p + i' := by
        rw [Nat.add_comm, Nat.add_mul_div_right _ _ (by omega), Nat.div_eq_of_lt hj, Nat.zero_add]
      have e2 : ((256 * p + i') * (k + 2) + j) % (k + 2) = j := by
        rw [Nat.add_comm, Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt hj]
      rw [e1, e2, show (256 * p + i') / 256 = p by omega, show (256 * p + i') % 256 = i' by omega]
  have hek := inBytes_den w (ekBase k n) ekh fun j hj c hc => by
    rw [hsw _ (by unfold uBase384; omega)]
    simp only [hsInput, show ¬ 8 * (ekBase k n + j) + c < shareBits k n by omega, ↓reduceIte, Kdf.bytesInput,
      show (8 * (ekBase k n + j) + c - shareBits k n) / 8 = j by omega,
      show (8 * (ekBase k n + j) + c - shareBits k n) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_left hj]
  have hhs := inBytes_den w (ekBase k n + 32) hh fun j hj c hc => by
    rw [hsw _ (by unfold uBase384; omega)]
    simp only [hsInput, show ¬ 8 * (ekBase k n + 32 + j) + c < shareBits k n by omega, ↓reduceIte,
      Kdf.bytesInput, show (8 * (ekBase k n + 32 + j) + c - shareBits k n) / 8 = 32 + j by omega,
      show (8 * (ekBase k n + 32 + j) + c - shareBits k n) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_right (show ekh.length ≤ 32 + j by omega), hekh,
      Nat.add_sub_cancel_left]
  have hu : ∀ q, q ≤ n → ∀ j, j < 255 → w (uBase384 k n + 255 * q + j) = (us q).testBit j := fun q hq j hj => by
    rw [hin _ (by unfold hybrid384Inputs; have : 255 * q + j < 255 * (n + 1) := by omega
                  omega)]
    simp only [hybrid384Input, show ¬ uBase384 k n + 255 * q + j < uBase384 k n by omega, ↓reduceIte,
      show (uBase384 k n + 255 * q + j - uBase384 k n) / 255 = q by omega,
      show (uBase384 k n + 255 * q + j - uBase384 k n) % 255 = j by omega]
  rw [hekh] at hek
  rw [hhh] at hhs
  have h := (hybrid384P_sound k n rs us hus ekh hh hekh).program _ _ w
    ((hybrid384Prog k n).eval_sat (hybrid384Prog_wf k n) _) hshares hu hek hhs
  show ((((hybrid384P k n).run (hybrid384Inputs k n)).val.flatMap fun x => x.toList).getD (8 * i + b)
    (Lin.const false)).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  exact h.2 i (by rw [h.1]; simpa [hybrid384Spec, Kdf384.deriveSecret_length, Kdf384.hkdfExtract_length] using hi) b hb

end PqTlsn.Circuit.Hybrid384
