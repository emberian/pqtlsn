import PqTlsn.Circuit.Kdf

/-! # `PqTlsn.Circuit.KeyUpdate` — the next application traffic secret

RFC 8446 §7.2: after a `KeyUpdate`, `application_traffic_secret_{N+1} =
HKDF-Expand-Label(application_traffic_secret_N, "traffic upd", "", Hash.length)`. For SHA-256 this
is one HMAC key (two compressions) and one Expand-Label block (two more). `keyUpdate_eval` states
what the emitted program computes, as `appStage_eval` does for the application stage. -/

namespace PqTlsn.Circuit.KeyUpdate

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Kdf PqTlsn.Spec.Kdf

set_option autoImplicit false

/-- From a traffic secret (input bytes `0 .. 31`), the next one. -/
def keyUpdateP : PB (List Byte) := do
  let k ← hmacKeyP (inBytes 0 32)
  expandLabelP k "traffic upd" [] 32

/-- RFC 8446 §7.2. -/
def keyUpdateSpec (s : List UInt8) : List UInt8 := expandLabel s "traffic upd" [] 32

theorem keyUpdateP_sound (s : List UInt8) (hs : s.length = 32) :
    PSound keyUpdateP fun w d => BsDen w (inBytes 0 32) s → BsDen w d (keyUpdateSpec s) := by
  unfold keyUpdateP
  refine PSound.bind (hmacKeyP_sound _ s) fun k =>
    (expandLabelP_sound k "traffic upd" [] 32 s [] (by omega)).mono fun w d h hk hs' =>
      h (hk hs') ⟨rfl, fun i hi => absurd hi (Nat.not_lt_zero _)⟩

theorem pfresh_keyUpdateP : PFresh keyUpdateP 256 fun n d => BytesBelow n d := by
  unfold keyUpdateP
  exact PFresh.bind (pfresh_hmacKeyP (inBytes_below 0 32 256 (by decide))) fun k _ _ hk =>
    pfresh_expandLabelP hk (BytesBelow.nil _) _ _

/-- 256 inputs (the secret, byte `i` bit `b` at `8 i + b`), 32 output bytes. -/
def keyUpdateProg : Prog := program 256 keyUpdateP fun d => d.flatMap fun x => x.toList

theorem keyUpdateProg_wf : keyUpdateProg.Wf = true := PFresh.wf pfresh_keyUpdateP _

/-- **The emitted program computes the next traffic secret.** Evaluating `keyUpdateProg` from
the bits of a 32-byte traffic secret `s`, output `8 i + b` is bit `b` of byte `i` of
`HKDF-Expand-Label(s, "traffic upd", "", 32)`. -/
theorem keyUpdate_eval (s : List UInt8) (hs : s.length = 32) :
    ∀ (i : Nat) (_ : i < 32) (b : Nat) (_ : b < 8),
      (keyUpdateProg.outputs.getD (8 * i + b) (Lin.const false)).val (keyUpdateProg.eval (bytesInput s)) =
        ((keyUpdateSpec s).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := keyUpdateProg.eval (bytesInput s)
  have hin : ∀ t, t < 256 → w t = bytesInput s t := fun t ht => keyUpdateProg.eval_input keyUpdateProg_wf _ t ht
  have hm := inBytes_den w 0 s fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [bytesInput, show (8 * (0 + j) + c) / 8 = j by omega, show (8 * (0 + j) + c) % 8 = c by omega]
  rw [hs] at hm
  have h := (keyUpdateP_sound s hs).program 256 _ w (keyUpdateProg.eval_sat keyUpdateProg_wf _) hm
  show ((((keyUpdateP.run 256).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false))).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  exact h.2 i (by rw [h.1]; simpa [keyUpdateSpec, expandLabel, hkdfExpand1, hmac, sha256_length] using hi) b hb

end PqTlsn.Circuit.KeyUpdate
