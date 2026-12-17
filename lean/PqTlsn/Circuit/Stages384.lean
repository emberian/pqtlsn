import PqTlsn.Circuit.Kdf384
import PqTlsn.Circuit.AppStage

/-! # `PqTlsn.Circuit.Stages384` — the handshake and application stages for SHA-384 suites

As `PqTlsn.Circuit.Handshake` and `PqTlsn.Circuit.AppStage`, with the key schedule on SHA-384
(`PqTlsn.Circuit.Kdf384`): transcript hashes and secrets are 48 bytes.

* `hs384_eval`: from the rounded ML-KEM shares, `H(ek)` and the 48-byte transcript hash, the
  program outputs `CHTS ‖ SHTS ‖ MS` of RFC 8446 §7.1 on `K = SHA3-512(m ‖ H(ek))[..32]`.
* `app384_eval`: from the master secret and the transcript hash, `CATS_0 ‖ SATS_0 ‖ key(32) ‖
  iv(12) ‖ Keccak-256("pqtlsn/sats" ‖ SATS_0) ‖ Keccak-256("pqtlsn/cats" ‖ CATS_0)`. -/

namespace PqTlsn.Circuit.Stages384

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Handshake
open PqTlsn.Circuit.Kdf (Byte BsDen constBytes BsDen.const BsDen.append BsDen.take BytesBelow BytesBelow.mono
  BytesBelow.append BytesBelow.const BytesBelow.nil BytesBelow.take inBytes inBytes_below inBytes_den bytesInput zeroB)
open PqTlsn.Circuit.Kdf384
open PqTlsn.Circuit.AppStage (satsDomain catsDomain BsDen.drop BytesBelow.drop kP kP_sound pfresh_kP)
open PqTlsn.Spec.Kdf384 PqTlsn.Spec.Keccak

set_option autoImplicit false

/-! ## The handshake stage -/

def hs384P (k n : Nat) : PB (List Byte) := do
  let ms ← forP (decodeP k n) (List.range 256)
  let m : List Byte := (List.range 32).map fun t => Vector.ofFn fun b : Fin 8 => ms.getD (8 * t + b.val) (Lin.const false)
  let K ← gP (m ++ inBytes (ekBase k n) 32 ++ constBytes ([0x06] ++ List.replicate 6 0 ++ [0x80]))
  let salt ← hmacKeyP (constBytes earlyDerived)
  let hs ← hmacP salt K
  let hk ← hmacKeyP hs
  let chts ← expandLabelP hk "c hs traffic" (inBytes (ekBase k n + 32) 48) 48
  let shts ← expandLabelP hk "s hs traffic" (inBytes (ekBase k n + 32) 48) 48
  let derived ← expandLabelP hk "derived" (constBytes (sha384 [])) 48
  let dk ← hmacKeyP derived
  let master ← hmacP dk (constBytes (List.replicate 48 0))
  pure (chts ++ shts ++ master)

def hs384Spec (m ekh hh : List UInt8) : List UInt8 :=
  let K := (sha3_512 (m ++ ekh)).take 32
  let hs := hkdfExtract earlyDerived K
  deriveSecret hs "c hs traffic" hh ++ deriveSecret hs "s hs traffic" hh ++
    hkdfExtract (deriveSecret hs "derived" (sha384 [])) (List.replicate 48 0)

theorem hs384P_sound (k n : Nat) (rs : Nat → Nat → Nat) (ekh hh : List UInt8) (hekh : ekh.length = 32) :
    PSound (hs384P k n) fun w d =>
      (∀ p, p ≤ n → ∀ i, i < 256 → ∀ j, j < k + 2 → w (shareWire k p i j) = (rs p i).testBit j) →
      BsDen w (inBytes (ekBase k n) 32) ekh → BsDen w (inBytes (ekBase k n + 32) 48) hh →
      BsDen w d (hs384Spec (msgOf k n rs) ekh hh) := by
  unfold hs384P
  have hmsg : (msgOf k n rs ++ ekh).length ≤ 70 := by simp [msgOf, hekh]
  let K := (sha3_512 (msgOf k n rs ++ ekh)).take 32
  let HS := hkdfExtract earlyDerived K
  let D := deriveSecret HS "derived" (sha384 [])
  refine PSound.bind (PSound.forP _ (fun i w o => (∀ p, p ≤ n → ∀ j, j < k + 2 →
    w (shareWire k p i j) = (rs p i).testBit j) → o.val w = mbit k n rs i) (decodeP_sound k n · rs) _) fun ms => ?_
  refine PSound.bind (gP_sound _ (msgOf k n rs ++ ekh) hmsg) fun Kf => ?_
  refine PSound.bind (hmacKeyP_sound _ earlyDerived) fun salt => ?_
  refine PSound.bind (hmacP_sound salt Kf earlyDerived K (by rw [Kdf384.earlyDerived_length]; omega)) fun hs => ?_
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
  intro w hmaster hdk hderived hshts hchts hhk hhs hsalt hK hms hw hekhw hhw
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
  have kHK := hhk (hhs (hsalt (BsDen.const w earlyDerived)) (hK hblk))
  have kD := hderived kHK (BsDen.const w (sha384 []))
  exact ((hchts kHK hhw).append (hshts kHK hhw)).append (hmaster (hdk kD) (BsDen.const w _))

theorem pfresh_hs384P (k n : Nat) : PFresh (hs384P k n) (shareBits k n + 640) fun m d => BytesBelow m d := by
  unfold hs384P
  have h8 : 8 * ekBase k n = shareBits k n := by unfold ekBase shareBits; rw [← Nat.mul_assoc, ← Nat.mul_assoc]
  refine PFresh.bind (pfresh_forP _ (fun m o => o.below m = true) (fun _ _ _ h hb => Lin.below_mono hb h) _
    fun i hi => (pfresh_decodeP k n i (List.mem_range.mp hi)).weaken (Nat.le_add_right _ _)) fun ms n1 h1 hms => ?_
  have hm : BytesBelow n1 ((List.range 32).map fun t => Vector.ofFn fun b : Fin 8 =>
      ms.getD (8 * t + b.val) (Lin.const false)) := fun x hx c hc => by
    simp only [List.mem_map, List.mem_range] at hx
    obtain ⟨t, _, rfl⟩ := hx
    simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
    cases hg : ms[8 * t + c]? with
    | none => rfl
    | some y => exact hms y (List.mem_of_getElem? hg)
  have hek := inBytes_below (ekBase k n) 32 n1 (by omega)
  have hhh := inBytes_below (ekBase k n + 32) 48 n1 (by omega)
  refine PFresh.bind (pfresh_gP ((hm.append hek).append (BytesBelow.const _ _))) fun K n2 h2 hK => ?_
  refine PFresh.bind (pfresh_hmacKeyP (BytesBelow.const _ _)) fun salt n3 h3 hsalt => ?_
  refine PFresh.bind (pfresh_hmacP hsalt (hK.mono h3)) fun hs n4 h4 hhs => ?_
  refine PFresh.bind (pfresh_hmacKeyP hhs) fun hk n5 h5 hhk => ?_
  have hhh5 := hhh.mono (show n1 ≤ n5 by omega)
  refine PFresh.bind (pfresh_expandLabelP hhk hhh5 _ _) fun chts n6 h6 hchts => ?_
  refine PFresh.bind (pfresh_expandLabelP (hhk.mono h6) (hhh5.mono h6) _ _) fun shts n7 h7 hshts => ?_
  refine PFresh.bind (pfresh_expandLabelP ((hhk.mono h6).mono h7) (BytesBelow.const _ _) _ _)
    fun der n8 h8 hder => ?_
  refine PFresh.bind (pfresh_hmacKeyP hder) fun dk n9 h9 hdk => ?_
  refine PFresh.bind (pfresh_hmacP hdk (BytesBelow.const _ _)) fun master n10 h10 hmaster => ?_
  exact PFresh.pure _ fun n11 h11 =>
    ((hchts.mono (by omega)).append (hshts.mono (by omega))).append (hmaster.mono h11)

def hs384Prog (k n : Nat) : Prog := program (shareBits k n + 640) (hs384P k n) fun d => d.flatMap fun x => x.toList

theorem hs384Prog_wf (k n : Nat) : (hs384Prog k n).Wf = true := PFresh.wf (pfresh_hs384P k n) _

/-- **The emitted SHA-384 handshake program.** Evaluating `hs384Prog k n` from the rounded shares
`rs p i`, `H(ek)` (32 bytes) and the transcript hash `hh` (48 bytes), output `8 i + b` is bit `b`
of byte `i` of `CHTS ‖ SHTS ‖ MS` (RFC 8446 §7.1 with SHA-384) on `K = SHA3-512(m ‖ H(ek))[..32]`. -/
theorem hs384_eval (k n : Nat) (rs : Nat → Nat → Nat) (ekh hh : List UInt8) (hekh : ekh.length = 32)
    (hhh : hh.length = 48) :
    ∀ (i : Nat) (_ : i < 144) (b : Nat) (_ : b < 8),
      ((hs384Prog k n).outputs.getD (8 * i + b) (Lin.const false)).val ((hs384Prog k n).eval (hsInput k n rs ekh hh)) =
        ((hs384Spec (msgOf k n rs) ekh hh).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := (hs384Prog k n).eval (hsInput k n rs ekh hh)
  have hin : ∀ t, t < shareBits k n + 640 → w t = hsInput k n rs ekh hh t :=
    fun t ht => (hs384Prog k n).eval_input (hs384Prog_wf k n) _ t ht
  have h8 : 8 * ekBase k n = shareBits k n := by unfold ekBase shareBits; rw [← Nat.mul_assoc, ← Nat.mul_assoc]
  have hshares : ∀ p, p ≤ n → ∀ i, i < 256 → ∀ j, j < k + 2 → w (shareWire k p i j) = (rs p i).testBit j :=
    fun p hp i' hi' j hj => by
      have hlt := shareWire_lt k n p i' j hp hi' hj
      rw [hin _ (by omega)]
      simp only [hsInput]
      rw [if_pos hlt]
      simp only [shareWire]
      have e1 : ((256 * p + i') * (k + 2) + j) / (k + 2) = 256 * p + i' := by
        rw [Nat.add_comm, Nat.add_mul_div_right _ _ (by omega), Nat.div_eq_of_lt hj, Nat.zero_add]
      have e2 : ((256 * p + i') * (k + 2) + j) % (k + 2) = j := by
        rw [Nat.add_comm, Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt hj]
      rw [e1, e2, show (256 * p + i') / 256 = p by omega, show (256 * p + i') % 256 = i' by omega]
  have hek := inBytes_den w (ekBase k n) ekh fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [hsInput, show ¬ 8 * (ekBase k n + j) + c < shareBits k n by omega, ↓reduceIte, bytesInput,
      show (8 * (ekBase k n + j) + c - shareBits k n) / 8 = j by omega,
      show (8 * (ekBase k n + j) + c - shareBits k n) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_left hj]
  have hhs := inBytes_den w (ekBase k n + 32) hh fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [hsInput, show ¬ 8 * (ekBase k n + 32 + j) + c < shareBits k n by omega, ↓reduceIte,
      bytesInput, show (8 * (ekBase k n + 32 + j) + c - shareBits k n) / 8 = 32 + j by omega,
      show (8 * (ekBase k n + 32 + j) + c - shareBits k n) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_right (show ekh.length ≤ 32 + j by omega), hekh,
      Nat.add_sub_cancel_left]
  rw [hekh] at hek
  rw [hhh] at hhs
  have h := (hs384P_sound k n rs ekh hh hekh).program _ _ w ((hs384Prog k n).eval_sat (hs384Prog_wf k n) _) hshares hek hhs
  show ((((hs384P k n).run (shareBits k n + 640)).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false)).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  exact h.2 i (by rw [h.1]; simpa [hs384Spec, Kdf384.deriveSecret_length, Kdf384.hkdfExtract_length] using hi) b hb

/-! ## The application stage -/

/-- The Keccak-256 padding of a 59-byte message (`"pqtlsn/sats"` or `"pqtlsn/cats"` and a
48-byte secret). -/
def satsPad48 : List UInt8 := [0x01] ++ List.replicate 75 0 ++ [0x80]

def app384P : PB (List Byte) := do
  let mk ← hmacKeyP (inBytes 0 48)
  let cats ← expandLabelP mk "c ap traffic" (inBytes 48 48) 48
  let sats ← expandLabelP mk "s ap traffic" (inBytes 48 48) 48
  let ck ← hmacKeyP cats
  let key ← expandLabelP ck "key" [] 32
  let iv ← expandLabelP ck "iv" [] 12
  let c ← kP (constBytes satsDomain ++ sats ++ constBytes satsPad48)
  let cc ← kP (constBytes catsDomain ++ cats ++ constBytes satsPad48)
  pure (cats ++ sats ++ key ++ iv ++ c ++ cc)

/-- `CATS_0 ‖ SATS_0 ‖ key(32) ‖ iv(12) ‖ Keccak-256("pqtlsn/sats" ‖ SATS_0) ‖
Keccak-256("pqtlsn/cats" ‖ CATS_0)` for SHA-384. -/
def app384Spec (ms hh : List UInt8) : List UInt8 :=
  let cats := deriveSecret ms "c ap traffic" hh
  let sats := deriveSecret ms "s ap traffic" hh
  cats ++ sats ++ expandLabel cats "key" [] 32 ++ expandLabel cats "iv" [] 12 ++ keccak256 (satsDomain ++ sats) ++
    keccak256 (catsDomain ++ cats)

theorem app384P_sound (ms hh : List UInt8) (hms : ms.length = 48) :
    PSound app384P fun w d => BsDen w (inBytes 0 48) ms → BsDen w (inBytes 48 48) hh → BsDen w d (app384Spec ms hh) := by
  unfold app384P
  let C := deriveSecret ms "c ap traffic" hh
  let S := deriveSecret ms "s ap traffic" hh
  have hC : C.length ≤ 128 := by simp [C, Kdf384.deriveSecret_length]
  have hlen : (satsDomain ++ S).length = 59 := by simp [S, satsDomain, Kdf384.deriveSecret_length]
  have hclen : (catsDomain ++ C).length = 59 := by simp [C, catsDomain, Kdf384.deriveSecret_length]
  refine PSound.bind (hmacKeyP_sound _ ms) fun mk => ?_
  refine PSound.bind (expandLabelP_sound mk "c ap traffic" _ 48 ms hh (by omega)) fun cats => ?_
  refine PSound.bind (expandLabelP_sound mk "s ap traffic" _ 48 ms hh (by omega)) fun sats => ?_
  refine PSound.bind (hmacKeyP_sound cats C) fun ck => ?_
  refine PSound.bind (expandLabelP_sound ck "key" [] 32 C [] hC) fun key => ?_
  refine PSound.bind (expandLabelP_sound ck "iv" [] 12 C [] hC) fun iv => ?_
  refine PSound.bind (kP_sound _ (satsDomain ++ S) (by omega)) fun c => ?_
  refine PSound.bind (kP_sound _ (catsDomain ++ C) (by omega)) fun cc => PSound.pure _ ?_
  intro w hcc hc hiv hkey hck hsats hcats hmk hm hh'
  have k := hmk hm
  have kc : BsDen w cats C := hcats k hh'
  have ks : BsDen w sats S := hsats k hh'
  have kck := hck kc
  have e0 : BsDen w ([] : List Byte) ([] : List UInt8) := ⟨rfl, fun i hi => absurd hi (Nat.not_lt_zero _)⟩
  have hblk := ((BsDen.const w satsDomain).append ks).append (BsDen.const w satsPad48)
  have e : keccak256Block (satsDomain ++ S) = satsDomain ++ S ++ satsPad48 := by
    simp [keccak256Block, hlen, satsPad48, List.append_assoc]
  rw [← e] at hblk
  have hcblk := ((BsDen.const w catsDomain).append kc).append (BsDen.const w satsPad48)
  have ec : keccak256Block (catsDomain ++ C) = catsDomain ++ C ++ satsPad48 := by
    simp [keccak256Block, hclen, satsPad48, List.append_assoc]
  rw [← ec] at hcblk
  exact ((((kc.append ks).append (hkey kck e0)).append (hiv kck e0)).append (hc hblk)).append (hcc hcblk)

theorem pfresh_app384P : PFresh app384P 768 fun n d => BytesBelow n d := by
  unfold app384P
  have hms := inBytes_below 0 48 768 (by decide)
  have hhh := inBytes_below 48 48 768 (by decide)
  refine PFresh.bind (pfresh_hmacKeyP hms) fun mk n1 h1 hmk => ?_
  refine PFresh.bind (pfresh_expandLabelP hmk (hhh.mono h1) _ _) fun cats n2 h2 hcats => ?_
  refine PFresh.bind (pfresh_expandLabelP (hmk.mono h2) ((hhh.mono h1).mono h2) _ _) fun sats n3 h3 hsats => ?_
  refine PFresh.bind (pfresh_hmacKeyP (hcats.mono h3)) fun ck n4 h4 hck => ?_
  refine PFresh.bind (pfresh_expandLabelP hck (BytesBelow.nil _) _ _) fun key n5 h5 hkey => ?_
  refine PFresh.bind (pfresh_expandLabelP (hck.mono h5) (BytesBelow.nil _) _ _) fun iv n6 h6 hiv => ?_
  refine PFresh.bind (pfresh_kP (((BytesBelow.const _ _).append (hsats.mono (by omega))).append (BytesBelow.const _ _)))
    fun c n7 h7 hc => ?_
  refine PFresh.bind (pfresh_kP (((BytesBelow.const _ _).append (hcats.mono (by omega))).append (BytesBelow.const _ _)))
    fun cc n8 h8 hcc => ?_
  exact PFresh.pure _ fun n9 h9 =>
    ((((((hcats.mono (by omega)).append (hsats.mono (by omega))).append (hkey.mono (by omega))).append
      (hiv.mono (by omega))).append (hc.mono (by omega))).append (hcc.mono h9))

def app384Prog : Prog := program 768 app384P fun d => d.flatMap fun x => x.toList

theorem app384Prog_wf : app384Prog.Wf = true := PFresh.wf pfresh_app384P _

/-- **The emitted SHA-384 application-stage program.** Evaluating `app384Prog` from the bits of the
master secret `ms` and the transcript hash `hh` (48 bytes each), output `8 i + b` is bit `b` of
byte `i` of `CATS_0 ‖ SATS_0 ‖ key ‖ iv ‖ Keccak-256("pqtlsn/sats" ‖ SATS_0) ‖
Keccak-256("pqtlsn/cats" ‖ CATS_0)`. -/
theorem app384_eval (ms hh : List UInt8) (hms : ms.length = 48) (hhh : hh.length = 48) :
    ∀ (i : Nat) (_ : i < 204) (b : Nat) (_ : b < 8),
      (app384Prog.outputs.getD (8 * i + b) (Lin.const false)).val (app384Prog.eval (bytesInput (ms ++ hh))) =
        ((app384Spec ms hh).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := app384Prog.eval (bytesInput (ms ++ hh))
  have hin : ∀ t, t < 768 → w t = bytesInput (ms ++ hh) t := fun t ht => app384Prog.eval_input app384Prog_wf _ t ht
  have hm := inBytes_den w 0 ms fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [bytesInput, show (8 * (0 + j) + c) / 8 = j by omega, show (8 * (0 + j) + c) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_left hj]
  have hh' := inBytes_den w 48 hh fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [bytesInput, show (8 * (48 + j) + c) / 8 = 48 + j by omega, show (8 * (48 + j) + c) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_right (show ms.length ≤ 48 + j by omega), hms,
      Nat.add_sub_cancel_left]
  rw [hms] at hm
  rw [hhh] at hh'
  have h := (app384P_sound ms hh hms).program 768 _ w (app384Prog.eval_sat app384Prog_wf _) hm hh'
  show ((((app384P.run 768).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false))).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  have hl : (app384Spec ms hh).length = 204 := by
    simp [app384Spec, Kdf384.deriveSecret_length, expandLabel, hkdfExpand1, Kdf384.hmac_length, keccak256]
  exact h.2 i (by rw [h.1, hl]; exact hi) b hb

/-! ## KeyUpdate -/

/-- RFC 8446 §7.2 for SHA-384: from a 48-byte traffic secret, the next one. -/
def keyUpdate384P : PB (List Byte) := do
  let k ← hmacKeyP (inBytes 0 48)
  expandLabelP k "traffic upd" [] 48

def keyUpdate384Spec (s : List UInt8) : List UInt8 := expandLabel s "traffic upd" [] 48

theorem keyUpdate384P_sound (s : List UInt8) (hs : s.length = 48) :
    PSound keyUpdate384P fun w d => BsDen w (inBytes 0 48) s → BsDen w d (keyUpdate384Spec s) := by
  unfold keyUpdate384P
  refine PSound.bind (hmacKeyP_sound _ s) fun k =>
    (expandLabelP_sound k "traffic upd" [] 48 s [] (by omega)).mono fun w d h hk hs' =>
      h (hk hs') ⟨rfl, fun i hi => absurd hi (Nat.not_lt_zero _)⟩

theorem pfresh_keyUpdate384P : PFresh keyUpdate384P 384 fun n d => BytesBelow n d := by
  unfold keyUpdate384P
  exact PFresh.bind (pfresh_hmacKeyP (inBytes_below 0 48 384 (by decide))) fun k _ _ hk =>
    pfresh_expandLabelP hk (BytesBelow.nil _) _ _

def keyUpdate384Prog : Prog := program 384 keyUpdate384P fun d => d.flatMap fun x => x.toList

theorem keyUpdate384Prog_wf : keyUpdate384Prog.Wf = true := PFresh.wf pfresh_keyUpdate384P _

/-- **The emitted SHA-384 KeyUpdate program.** From the bits of a 48-byte traffic secret `s`,
output `8 i + b` is bit `b` of byte `i` of `HKDF-Expand-Label(s, "traffic upd", "", 48)`. -/
theorem keyUpdate384_eval (s : List UInt8) (hs : s.length = 48) :
    ∀ (i : Nat) (_ : i < 48) (b : Nat) (_ : b < 8),
      (keyUpdate384Prog.outputs.getD (8 * i + b) (Lin.const false)).val (keyUpdate384Prog.eval (bytesInput s)) =
        ((keyUpdate384Spec s).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := keyUpdate384Prog.eval (bytesInput s)
  have hin : ∀ t, t < 384 → w t = bytesInput s t := fun t ht => keyUpdate384Prog.eval_input keyUpdate384Prog_wf _ t ht
  have hm := inBytes_den w 0 s fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [bytesInput, show (8 * (0 + j) + c) / 8 = j by omega, show (8 * (0 + j) + c) % 8 = c by omega]
  rw [hs] at hm
  have h := (keyUpdate384P_sound s hs).program 384 _ w (keyUpdate384Prog.eval_sat keyUpdate384Prog_wf _) hm
  show ((((keyUpdate384P.run 384).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false))).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  exact h.2 i (by rw [h.1]; simpa [keyUpdate384Spec, expandLabel, hkdfExpand1, Kdf384.hmac_length] using hi) b hb

end PqTlsn.Circuit.Stages384
