import PqTlsn.Circuit.Handshake

/-! # `PqTlsn.Circuit.AppStage` — the SHA-256 application stage's computed outputs

`session::application_stage` derives, from the master secret and the transcript hash through the
server `Finished`, `CATS_0 ‖ SATS_0 ‖ key ‖ iv` (RFC 8446 §7.1/§7.3, `appKeysP`) and the
commitment `SHA3-512("pqtlsn/sats" ‖ SATS_0)[..32]` every party receives
(`pqtlsn_mpc::quorum::sats_commitment`). `appStage_eval` states that the emitted program outputs
exactly these 140 bytes. What the stage adds outside the program (the prover's pad on `SATS_0`
and the Shamir sharing of the padded value) is XOR-only. -/

namespace PqTlsn.Circuit.AppStage

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Kdf PqTlsn.Circuit.Handshake
open PqTlsn.Spec.Kdf PqTlsn.Spec.Keccak

set_option autoImplicit false

/-- `"pqtlsn/sats"`. -/
def satsDomain : List UInt8 := [0x70, 0x71, 0x74, 0x6c, 0x73, 0x6e, 0x2f, 0x73, 0x61, 0x74, 0x73]

def appStageP : PB (List Byte) := do
  let keys ← appKeysP
  let c ← gP (constBytes satsDomain ++ (keys.drop 32).take 32 ++ constBytes ([0x06] ++ List.replicate 27 0 ++ [0x80]))
  pure (keys ++ c)

/-- `CATS_0 ‖ SATS_0 ‖ key ‖ iv ‖ SHA3-512("pqtlsn/sats" ‖ SATS_0)[..32]`. -/
def appStageSpec (ms hh : List UInt8) : List UInt8 :=
  appKeysSpec ms hh ++ (sha3_512 (satsDomain ++ deriveSecret ms "s ap traffic" hh)).take 32

theorem BsDen.drop {w : Nat → Bool} {xs : List Byte} {bs : List UInt8} (h : BsDen w xs bs) (n : Nat) :
    BsDen w (xs.drop n) (bs.drop n) := by
  refine ⟨by simp [h.1], fun i hi => ?_⟩
  simp only [List.length_drop] at hi
  have := h.2 (n + i) (by omega)
  simp only [List.getD_eq_getElem?_getD, List.getElem?_drop] at this ⊢
  exact this

theorem sats_of_spec (ms hh : List UInt8) :
    ((appKeysSpec ms hh).drop 32).take 32 = deriveSecret ms "s ap traffic" hh := by
  have h1 := deriveSecret_length ms "c ap traffic" hh
  have h2 := deriveSecret_length ms "s ap traffic" hh
  simp only [appKeysSpec, List.append_assoc]
  rw [List.drop_append_of_le_length (by omega), List.drop_of_length_le (by omega), List.nil_append,
    List.take_append_of_le_length (by omega), List.take_of_length_le (by omega)]

theorem appStageP_sound (ms hh : List UInt8) (hms : ms.length = 32) :
    PSound appStageP fun w d => BsDen w (inBytes 0 32) ms → BsDen w (inBytes 32 32) hh →
      BsDen w d (appStageSpec ms hh) := by
  unfold appStageP
  let S := deriveSecret ms "s ap traffic" hh
  have hlen : (satsDomain ++ S).length ≤ 70 := by
    simp [S, satsDomain, deriveSecret_length]
  refine PSound.bind (appKeysP_sound ms hh hms) fun keys => ?_
  refine PSound.bind (gP_sound _ (satsDomain ++ S) hlen) fun c => PSound.pure _ ?_
  intro w hc hkeys hm hh'
  have k := hkeys hm hh'
  have hs := (BsDen.drop k 32).take 32
  rw [sats_of_spec] at hs
  have hblk := ((BsDen.const w satsDomain).append hs).append (BsDen.const w ([0x06] ++ List.replicate 27 0 ++ [0x80]))
  have e : sha3_512Block (satsDomain ++ S) = satsDomain ++ S ++ ([0x06] ++ List.replicate 27 0 ++ [0x80]) := by
    have : (satsDomain ++ S).length = 43 := by simp [S, satsDomain, deriveSecret_length]
    simp [sha3_512Block, this, List.append_assoc]
  rw [← e] at hblk
  exact k.append (hc hblk)

theorem BytesBelow.drop {k : Nat} {xs : List Byte} (h : BytesBelow k xs) (n : Nat) : BytesBelow k (xs.drop n) :=
  fun x hx => h x (List.mem_of_mem_drop hx)

theorem pfresh_appStageP : PFresh appStageP 512 fun n d => BytesBelow n d := by
  unfold appStageP
  refine PFresh.bind pfresh_appKeysP fun keys n1 _ hkeys => ?_
  refine PFresh.bind (pfresh_gP (((BytesBelow.const _ _).append (BytesBelow.take (AppStage.BytesBelow.drop hkeys 32) 32)).append
    (BytesBelow.const _ _))) fun c n2 h2 hc => PFresh.pure _ fun n3 h3 => (BytesBelow.mono hkeys (by omega)).append (BytesBelow.mono hc h3)

/-- 512 inputs (master secret, then the transcript hash), the 140 output bytes. -/
def appStageProg : Prog := program 512 appStageP fun d => d.flatMap fun x => x.toList

theorem appStageProg_wf : appStageProg.Wf = true := PFresh.wf pfresh_appStageP _

/-- **The emitted application-stage program.** Evaluating `appStageProg` from the bits of the
master secret `ms` and the transcript hash `hh`, output `8 i + b` is bit `b` of byte `i` of
`CATS_0 ‖ SATS_0 ‖ key ‖ iv ‖ SHA3-512("pqtlsn/sats" ‖ SATS_0)[..32]`. -/
theorem appStage_eval (ms hh : List UInt8) (hms : ms.length = 32) (hhh : hh.length = 32) :
    ∀ (i : Nat) (_ : i < 140) (b : Nat) (_ : b < 8),
      (appStageProg.outputs.getD (8 * i + b) (Lin.const false)).val (appStageProg.eval (bytesInput (ms ++ hh))) =
        ((appStageSpec ms hh).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := appStageProg.eval (bytesInput (ms ++ hh))
  have hin : ∀ t, t < 512 → w t = bytesInput (ms ++ hh) t := fun t ht => appStageProg.eval_input appStageProg_wf _ t ht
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
  have h := (appStageP_sound ms hh hms).program 512 _ w (appStageProg.eval_sat appStageProg_wf _) hm hh'
  show ((((appStageP.run 512).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false))).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  have hl : (appStageSpec ms hh).length = 140 := by
    simp [appStageSpec, appKeysSpec, deriveSecret_length, expandLabel, hkdfExpand1, hmac, sha256_length, sha3_512]
  exact h.2 i (by rw [h.1, hl]; exact hi) b hb

end PqTlsn.Circuit.AppStage
