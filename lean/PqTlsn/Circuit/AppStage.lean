import PqTlsn.Circuit.Handshake

/-! # `PqTlsn.Circuit.AppStage` — the SHA-256 application stage's computed outputs

`session::application_stage` derives, from the master secret and the transcript hash through the
server `Finished`, `CATS_0 ‖ SATS_0 ‖ key ‖ iv` (RFC 8446 §7.1/§7.3) and the
commitment `SHA3-512("pqtlsn/sats" ‖ SATS_0)[..32]` every party receives
(`pqtlsn_mpc::quorum::sats_commitment`), for a client write key of `kl` bytes (32 for
ChaCha20-Poly1305, 16 for AES-128-GCM). `appStage_eval` states that the emitted program outputs
exactly these `108 + kl` bytes. What the stage adds outside the program (the prover's pad on `SATS_0`
and the Shamir sharing of the padded value) is XOR-only. -/

namespace PqTlsn.Circuit.AppStage

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Kdf PqTlsn.Circuit.Handshake
open PqTlsn.Spec.Kdf PqTlsn.Spec.Keccak

set_option autoImplicit false

/-- `"pqtlsn/sats"`. -/
def satsDomain : List UInt8 := [0x70, 0x71, 0x74, 0x6c, 0x73, 0x6e, 0x2f, 0x73, 0x61, 0x74, 0x73]

/-- The application stage for a client write key of `kl` bytes (32 for ChaCha20-Poly1305 and
AES-256-GCM, 16 for AES-128-GCM). -/
def appStageP (kl : Nat) : PB (List Byte) := do
  let mk ← hmacKeyP (inBytes 0 32)
  let cats ← expandLabelP mk "c ap traffic" (inBytes 32 32) 32
  let sats ← expandLabelP mk "s ap traffic" (inBytes 32 32) 32
  let ck ← hmacKeyP cats
  let key ← expandLabelP ck "key" [] kl
  let iv ← expandLabelP ck "iv" [] 12
  let c ← gP (constBytes satsDomain ++ sats ++ constBytes ([0x06] ++ List.replicate 27 0 ++ [0x80]))
  pure (cats ++ sats ++ key ++ iv ++ c)

/-- `CATS_0 ‖ SATS_0 ‖ key(kl) ‖ iv(12) ‖ SHA3-512("pqtlsn/sats" ‖ SATS_0)[..32]`. -/
def appStageSpec (kl : Nat) (ms hh : List UInt8) : List UInt8 :=
  let cats := deriveSecret ms "c ap traffic" hh
  let sats := deriveSecret ms "s ap traffic" hh
  cats ++ sats ++ expandLabel cats "key" [] kl ++ expandLabel cats "iv" [] 12 ++ (sha3_512 (satsDomain ++ sats)).take 32

theorem BsDen.drop {w : Nat → Bool} {xs : List Byte} {bs : List UInt8} (h : BsDen w xs bs) (n : Nat) :
    BsDen w (xs.drop n) (bs.drop n) := by
  refine ⟨by simp [h.1], fun i hi => ?_⟩
  simp only [List.length_drop] at hi
  have := h.2 (n + i) (by omega)
  simp only [List.getD_eq_getElem?_getD, List.getElem?_drop] at this ⊢
  exact this

theorem BytesBelow.drop {k : Nat} {xs : List Byte} (h : BytesBelow k xs) (n : Nat) : BytesBelow k (xs.drop n) :=
  fun x hx => h x (List.mem_of_mem_drop hx)

theorem appStageP_sound (kl : Nat) (ms hh : List UInt8) (hms : ms.length = 32) :
    PSound (appStageP kl) fun w d => BsDen w (inBytes 0 32) ms → BsDen w (inBytes 32 32) hh →
      BsDen w d (appStageSpec kl ms hh) := by
  unfold appStageP
  let C := deriveSecret ms "c ap traffic" hh
  let S := deriveSecret ms "s ap traffic" hh
  have hC : C.length ≤ 64 := by simp [C, deriveSecret_length]
  have hlen : (satsDomain ++ S).length = 43 := by simp [S, satsDomain, deriveSecret_length]
  refine PSound.bind (hmacKeyP_sound _ ms) fun mk => ?_
  refine PSound.bind (expandLabelP_sound mk "c ap traffic" _ 32 ms hh (by omega)) fun cats => ?_
  refine PSound.bind (expandLabelP_sound mk "s ap traffic" _ 32 ms hh (by omega)) fun sats => ?_
  refine PSound.bind (hmacKeyP_sound cats C) fun ck => ?_
  refine PSound.bind (expandLabelP_sound ck "key" [] kl C [] hC) fun key => ?_
  refine PSound.bind (expandLabelP_sound ck "iv" [] 12 C [] hC) fun iv => ?_
  refine PSound.bind (gP_sound _ (satsDomain ++ S) (by omega)) fun c => PSound.pure _ ?_
  intro w hc hiv hkey hck hsats hcats hmk hm hh'
  have k := hmk hm
  have kc : BsDen w cats C := hcats k hh'
  have ks : BsDen w sats S := hsats k hh'
  have kck := hck kc
  have e0 : BsDen w ([] : List Byte) ([] : List UInt8) := ⟨rfl, fun i hi => absurd hi (Nat.not_lt_zero _)⟩
  have hblk := ((BsDen.const w satsDomain).append ks).append (BsDen.const w ([0x06] ++ List.replicate 27 0 ++ [0x80]))
  have e : sha3_512Block (satsDomain ++ S) = satsDomain ++ S ++ ([0x06] ++ List.replicate 27 0 ++ [0x80]) := by
    simp [sha3_512Block, hlen, List.append_assoc]
  rw [← e] at hblk
  exact (((kc.append ks).append (hkey kck e0)).append (hiv kck e0)).append (hc hblk)

theorem pfresh_appStageP (kl : Nat) : PFresh (appStageP kl) 512 fun n d => BytesBelow n d := by
  unfold appStageP
  have hms := inBytes_below 0 32 512 (by decide)
  have hhh := inBytes_below 32 32 512 (by decide)
  refine PFresh.bind (pfresh_hmacKeyP hms) fun mk n1 h1 hmk => ?_
  refine PFresh.bind (pfresh_expandLabelP hmk (hhh.mono h1) _ _) fun cats n2 h2 hcats => ?_
  refine PFresh.bind (pfresh_expandLabelP (hmk.mono h2) ((hhh.mono h1).mono h2) _ _) fun sats n3 h3 hsats => ?_
  refine PFresh.bind (pfresh_hmacKeyP (hcats.mono h3)) fun ck n4 h4 hck => ?_
  refine PFresh.bind (pfresh_expandLabelP hck (BytesBelow.nil _) _ _) fun key n5 h5 hkey => ?_
  refine PFresh.bind (pfresh_expandLabelP (hck.mono h5) (BytesBelow.nil _) _ _) fun iv n6 h6 hiv => ?_
  refine PFresh.bind (pfresh_gP (((BytesBelow.const _ _).append (hsats.mono (by omega))).append (BytesBelow.const _ _)))
    fun c n7 h7 hc => ?_
  exact PFresh.pure _ fun n8 h8 =>
    (((((hcats.mono (by omega)).append (hsats.mono (by omega))).append (hkey.mono (by omega))).append
      (hiv.mono (by omega))).append (hc.mono h8))

/-- 512 inputs (master secret, then the transcript hash), `108 + kl` output bytes. -/
def appStageProg (kl : Nat) : Prog := program 512 (appStageP kl) fun d => d.flatMap fun x => x.toList

theorem appStageProg_wf (kl : Nat) : (appStageProg kl).Wf = true := PFresh.wf (pfresh_appStageP kl) _

/-- **The emitted application-stage program.** For a key length `kl ≤ 32`, evaluating
`appStageProg kl` from the bits of the master secret `ms` and the transcript hash `hh`, output
`8 i + b` is bit `b` of byte `i` of
`CATS_0 ‖ SATS_0 ‖ key(kl) ‖ iv(12) ‖ SHA3-512("pqtlsn/sats" ‖ SATS_0)[..32]` (RFC 8446 §7.1, §7.3). -/
theorem appStage_eval (kl : Nat) (hkl : kl ≤ 32) (ms hh : List UInt8) (hms : ms.length = 32) (hhh : hh.length = 32) :
    ∀ (i : Nat) (_ : i < 108 + kl) (b : Nat) (_ : b < 8),
      ((appStageProg kl).outputs.getD (8 * i + b) (Lin.const false)).val ((appStageProg kl).eval (bytesInput (ms ++ hh))) =
        ((appStageSpec kl ms hh).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := (appStageProg kl).eval (bytesInput (ms ++ hh))
  have hin : ∀ t, t < 512 → w t = bytesInput (ms ++ hh) t :=
    fun t ht => (appStageProg kl).eval_input (appStageProg_wf kl) _ t ht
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
  have h := (appStageP_sound kl ms hh hms).program 512 _ w ((appStageProg kl).eval_sat (appStageProg_wf kl) _) hm hh'
  show (((((appStageP kl).run 512).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false))).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  have hl : (appStageSpec kl ms hh).length = 108 + kl := by
    simp [appStageSpec, deriveSecret_length, expandLabel, hkdfExpand1, hmac, sha256_length, sha3_512]; omega
  exact h.2 i (by rw [h.1, hl]; exact hi) b hb

end PqTlsn.Circuit.AppStage
