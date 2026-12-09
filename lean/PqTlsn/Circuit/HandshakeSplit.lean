import PqTlsn.Circuit.Handshake

/-! # `PqTlsn.Circuit.HandshakeSplit` — the handshake key schedule from a split hybrid secret

The split-hybrid key exchange of `pqtlsn-mpc` (`crate::split`): for `X25519MLKEM768` the prover
alone decapsulates ML-KEM-768 and knows `K`, the notary alone computes the X25519 secret `ss`, and
the TLS shared secret is `K ‖ ss` (RFC 10024 §4.3, ML-KEM first). The joint computation starts
at the Extract whose 64-byte input each party knows half of:

* input bytes `0 .. 31`: `K` (the prover's input wires), `32 .. 63`: `ss` (the notary's),
  `64 .. 95`: the transcript hash through `ServerHello`; bit `b` of byte `i` is wire `8 i + b`;
* `HS = HKDF-Extract(Derive-Secret(Early Secret, "derived", ""), K ‖ ss)`, then `CHTS`, `SHTS` and
  the master secret `HKDF-Extract(Derive-Secret(HS, "derived", ""), 0)` (RFC 8446 §7.1), by the
  SHA-256 programs of `PqTlsn.Circuit.Kdf`.

`handshake_split_eval` states that evaluating the emitted program gives `CHTS ‖ SHTS ‖ MS` of
`splitSpec (K ++ ss) hh`. -/

namespace PqTlsn.Circuit.HandshakeSplit

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Kdf
open PqTlsn.Circuit.Handshake (deriveSecret_length hkdfExtract_length earlyDerived_length)
open PqTlsn.Spec.Kdf (sha256 hkdfExtract deriveSecret earlyDerived)

set_option autoImplicit false

/-- RFC 8446 §7.1 on the shared secret `ikm`: `CHTS ‖ SHTS ‖ master secret`. -/
def splitSpec (ikm hh : List UInt8) : List UInt8 :=
  let hs := hkdfExtract earlyDerived ikm
  deriveSecret hs "c hs traffic" hh ++ deriveSecret hs "s hs traffic" hh ++
    hkdfExtract (deriveSecret hs "derived" (sha256 [])) (List.replicate 32 0)

def splitP : PB (List Byte) := do
  let salt ← hmacKeyP (constBytes earlyDerived)
  let hs ← hmacP salt (inBytes 0 64)
  let hk ← hmacKeyP hs
  let chts ← expandLabelP hk "c hs traffic" (inBytes 64 32) 32
  let shts ← expandLabelP hk "s hs traffic" (inBytes 64 32) 32
  let derived ← expandLabelP hk "derived" (constBytes (sha256 [])) 32
  let dk ← hmacKeyP derived
  let master ← hmacP dk (constBytes (List.replicate 32 0))
  pure (chts ++ shts ++ master)

theorem splitP_sound (ikm hh : List UInt8) :
    PSound splitP fun w d => BsDen w (inBytes 0 64) ikm → BsDen w (inBytes 64 32) hh →
      BsDen w d (splitSpec ikm hh) := by
  unfold splitP
  let HS := hkdfExtract earlyDerived ikm
  let D := deriveSecret HS "derived" (sha256 [])
  refine PSound.bind (hmacKeyP_sound _ earlyDerived) fun salt => ?_
  refine PSound.bind (hmacP_sound salt (inBytes 0 64) earlyDerived ikm (by rw [earlyDerived_length]; omega))
    fun hs => ?_
  refine PSound.bind (hmacKeyP_sound hs HS) fun hk => ?_
  refine PSound.bind (expandLabelP_sound hk "c hs traffic" _ 32 HS hh (by rw [hkdfExtract_length]; omega))
    fun chts => ?_
  refine PSound.bind (expandLabelP_sound hk "s hs traffic" _ 32 HS hh (by rw [hkdfExtract_length]; omega))
    fun shts => ?_
  refine PSound.bind (expandLabelP_sound hk "derived" _ 32 HS (sha256 []) (by rw [hkdfExtract_length]; omega))
    fun derived => ?_
  refine PSound.bind (hmacKeyP_sound derived D) fun dk => ?_
  refine PSound.bind (hmacP_sound dk _ D (List.replicate 32 0) (by rw [deriveSecret_length]; omega))
    fun master => PSound.pure _ ?_
  intro w hmaster hdk hderived hshts hchts hhk hhs hsalt hikm hhw
  have kHK := hhk (hhs (hsalt (BsDen.const w earlyDerived)) hikm)
  have kD := hderived kHK (BsDen.const w (sha256 []))
  exact ((hchts kHK hhw).append (hshts kHK hhw)).append (hmaster (hdk kD) (BsDen.const w _))

theorem pfresh_splitP : PFresh splitP 768 fun n d => BytesBelow n d := by
  unfold splitP
  have hikm := inBytes_below 0 64 768 (by decide)
  have hhh := inBytes_below 64 32 768 (by decide)
  refine PFresh.bind (pfresh_hmacKeyP (BytesBelow.const _ _)) fun salt n1 h1 hsalt => ?_
  refine PFresh.bind (pfresh_hmacP hsalt (hikm.mono h1)) fun hs n2 h2 hhs => ?_
  refine PFresh.bind (pfresh_hmacKeyP hhs) fun hk n3 h3 hhk => ?_
  have hhh3 := hhh.mono (show 768 ≤ n3 by omega)
  refine PFresh.bind (pfresh_expandLabelP hhk hhh3 _ _) fun chts n4 h4 hchts => ?_
  refine PFresh.bind (pfresh_expandLabelP (hhk.mono h4) (hhh3.mono h4) _ _) fun shts n5 h5 hshts => ?_
  refine PFresh.bind (pfresh_expandLabelP ((hhk.mono h4).mono h5) (BytesBelow.const _ _) _ _)
    fun der n6 h6 hder => ?_
  refine PFresh.bind (pfresh_hmacKeyP hder) fun dk n7 h7 hdk => ?_
  refine PFresh.bind (pfresh_hmacP hdk (BytesBelow.const _ _)) fun master n8 h8 hmaster => ?_
  exact PFresh.pure _ fun n9 h9 =>
    ((hchts.mono (by omega)).append (hshts.mono (by omega))).append (hmaster.mono h9)

/-! ## The emitted program -/

/-- 768 inputs (`K`, `ss`, the transcript hash), outputs `CHTS ‖ SHTS ‖ MS`, byte `i` bit `b` at
output `8 i + b`. -/
def splitProg : Prog := program 768 splitP fun d => d.flatMap fun x => x.toList

theorem splitProg_wf : splitProg.Wf = true := PFresh.wf pfresh_splitP _

/-- **The emitted split handshake program computes the RFC 8446 handshake secrets of `K ‖ ss`.**
Evaluating `splitProg` (each call replaying `sha256_compress`) from the bits of the prover's `K`,
the notary's `ss` and the transcript hash `hh`, output `8 i + b` is bit `b` of byte `i` of
`splitSpec (K ++ ss) hh = CHTS ‖ SHTS ‖ MS`. -/
theorem handshake_split_eval (K ss hh : List UInt8) (hK : K.length = 32) (hss : ss.length = 32)
    (hhh : hh.length = 32) :
    ∀ (i : Nat) (_ : i < 96) (b : Nat) (_ : b < 8),
      (splitProg.outputs.getD (8 * i + b) (Lin.const false)).val (splitProg.eval (bytesInput (K ++ ss ++ hh))) =
        ((splitSpec (K ++ ss) hh).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := splitProg.eval (bytesInput (K ++ ss ++ hh))
  have hin : ∀ t, t < 768 → w t = bytesInput (K ++ ss ++ hh) t := fun t ht =>
    splitProg.eval_input splitProg_wf _ t ht
  have hlen : (K ++ ss).length = 64 := by simp [hK, hss]
  have hm := inBytes_den w 0 (K ++ ss) fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [bytesInput, show (8 * (0 + j) + c) / 8 = j by omega, show (8 * (0 + j) + c) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_left hj]
  have hh' := inBytes_den w 64 hh fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [bytesInput, show (8 * (64 + j) + c) / 8 = 64 + j by omega, show (8 * (64 + j) + c) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_right (show (K ++ ss).length ≤ 64 + j by omega), hlen,
      Nat.add_sub_cancel_left]
  rw [hlen] at hm
  rw [hhh] at hh'
  have h := (splitP_sound (K ++ ss) hh).program 768 _ w (splitProg.eval_sat splitProg_wf _) hm hh'
  show ((((splitP.run 768).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false))).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  exact h.2 i (by rw [h.1]; simpa [splitSpec, deriveSecret_length, hkdfExtract_length] using hi) b hb

end PqTlsn.Circuit.HandshakeSplit
