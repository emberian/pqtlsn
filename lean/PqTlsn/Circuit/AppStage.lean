import PqTlsn.Circuit.Handshake

/-! # `PqTlsn.Circuit.AppStage` — the SHA-256 application stage's computed outputs

`session::application_stage` derives, from the master secret and the transcript hash through the
server `Finished`, `CATS_0 ‖ SATS_0 ‖ key ‖ iv` (RFC 8446 §7.1/§7.3) and the commitments
`Keccak-256("pqtlsn/sats" ‖ SATS_0)` and `Keccak-256("pqtlsn/cats" ‖ CATS_0)` every party receives
(`0x01` padding, as Solana's `sol_keccak256` computes it, so a program can open them;
`pqtlsn_wire::digest::sats_commitment`, `pqtlsn_wire::digest::cats_commitment`), for a client
write key of `kl` bytes (32 for ChaCha20-Poly1305, 16 for AES-128-GCM). `appStage_eval` states that
the emitted program outputs exactly these `140 + kl` bytes. What the stage adds outside the program
(the prover's pads on `SATS_0` and `CATS_0` and the Shamir sharing of the padded values) is the
release programs of `PqTlsn.Circuit.Release`. -/

namespace PqTlsn.Circuit.AppStage

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Kdf PqTlsn.Circuit.Handshake
open PqTlsn.Spec.Kdf PqTlsn.Spec.Keccak
open PqTlsn.Circuit.Keccak (keccakCircuit keccakInput keccak_circuit_eval)

set_option autoImplicit false

/-- `"pqtlsn/sats"`. -/
def satsDomain : List UInt8 := [0x70, 0x71, 0x74, 0x6c, 0x73, 0x6e, 0x2f, 0x73, 0x61, 0x74, 0x73]

/-- `"pqtlsn/cats"`. -/
def catsDomain : List UInt8 := [0x70, 0x71, 0x74, 0x6c, 0x73, 0x6e, 0x2f, 0x63, 0x61, 0x74, 0x73]

/-- The Keccak-256 input lanes of a 136-byte block of byte forms, as `keccakInput` lays them out
(seventeen rate lanes, the capacity zero). -/
def laneIns136 (blk : List Byte) : List Lin :=
  (List.range 1600).map fun t =>
    if t < 1088 then (blk.getD (t / 8) zeroB)[t % 8]'(Nat.mod_lt _ (by decide)) else Lin.const false

/-- One `Keccak-f[1600]` on a 136-byte block in the rate; the first 32 bytes of the state. -/
def kP (blk : List Byte) : PB (List Byte) := do
  let o ← callP "keccak_f1600" keccakCircuit (laneIns136 blk)
  pure ((List.range 32).map fun t => Vector.ofFn fun b : Fin 8 => o.getD (8 * t + b.val) (Lin.const false))

theorem kP_sound (blk : List Byte) (msg : List UInt8) (hm : msg.length ≤ 134) :
    PSound (kP blk) fun w K => BsDen w blk (keccak256Block msg) → BsDen w K (keccak256 msg) := by
  unfold kP
  refine PSound.bind (PSound.call _ _ _) fun o => PSound.pure _ ?_
  intro w hout hb
  let S : State := Vector.ofFn fun i => if i.val < 17 then leLane (keccak256Block msg) i.val else 0
  refine ⟨by simp [keccak256], fun t ht => ?_⟩
  have ht' : t < 32 := by simpa using ht
  intro c hc
  have h1 := hout (8 * t + c)
  simp only [List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range ht', Option.map_some,
    Option.getD_some, Vector.getElem_ofFn]
  simp only [List.getD_eq_getElem?_getD] at h1
  rw [h1, callValue, eval_congr keccakCircuit (y := keccakInput S) fun u hu => ?_]
  · have hl : t / 8 < 25 := by omega
    have := keccak_circuit_eval S (t / 8) hl (8 * (t % 8) + c) (by omega)
    rw [show 64 * (t / 8) + (8 * (t % 8) + c) = 8 * t + c by omega] at this
    rw [this]
    simp only [keccak256, List.getElem?_map, List.getElem?_range ht', Option.map_some, Option.getD_some]
    rw [u8bit _ _ hc, Nat.testBit_div_two_pow, getElem!_pos (keccakF S) (t / 8) hl, Nat.add_comm c]
    rfl
  · rw [keccakCircuit_inputs] at hu
    simp only [laneIns136, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hu, Option.map_some,
      Option.getD_some, keccakInput, hu, ↓reduceDIte]
    have hlen : (keccak256Block msg).length = 136 := by simp [keccak256Block]; omega
    by_cases h1088 : u < 1088
    · simp only [h1088, ↓reduceIte]
      have hlane : u / 64 < 17 := by omega
      have e : S[u / 64]'(by omega) = leLane (keccak256Block msg) (u / 64) := by simp [S, hlane]
      rw [e, leLane_bit _ _ _ (Nat.mod_lt _ (by decide)),
        show 8 * (u / 64) + u % 64 / 8 = u / 8 by omega, show u % 64 % 8 = u % 8 by omega]
      have hu8 : u / 8 < blk.length := by rw [hb.1, hlen]; omega
      have := hb.2 (u / 8) hu8 (u % 8) (Nat.mod_lt _ (by decide))
      simpa [List.getD_eq_getElem?_getD] using this
    · simp only [h1088, ↓reduceIte, Lin.val_const]
      have e : S[u / 64]'(by omega) = 0 := by simp [S, show ¬ u / 64 < 17 by omega]
      rw [e]; simp

theorem pfresh_kP {blk : List Byte} {k : Nat} (hb : BytesBelow k blk) :
    PFresh (kP blk) k fun m d => BytesBelow m d := by
  unfold kP
  refine PFresh.bind (PFresh.call _ _ fun l hl => ?_) fun o m _ ho => PFresh.pure _ fun m' hm' x hx c hc => ?_
  · simp only [laneIns136, List.mem_map, List.mem_range] at hl
    obtain ⟨t, ht, rfl⟩ := hl
    split
    · exact hb.getD _ _ _
    · rfl
  · simp only [List.mem_map, List.mem_range] at hx
    obtain ⟨t, _, rfl⟩ := hx
    simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
    cases hg : o[8 * t + c]? with
    | none => rfl
    | some y => exact Lin.below_mono (ho y (List.mem_of_getElem? hg)) hm'

/-- The Keccak-256 padding of a 43-byte message (`"pqtlsn/sats"` or `"pqtlsn/cats"` and a
32-byte secret). -/
def satsPad32 : List UInt8 := [0x01] ++ List.replicate 91 0 ++ [0x80]

/-- The application stage for a client write key of `kl` bytes (32 for ChaCha20-Poly1305 and
AES-256-GCM, 16 for AES-128-GCM). -/
def appStageP (kl : Nat) : PB (List Byte) := do
  let mk ← hmacKeyP (inBytes 0 32)
  let cats ← expandLabelP mk "c ap traffic" (inBytes 32 32) 32
  let sats ← expandLabelP mk "s ap traffic" (inBytes 32 32) 32
  let ck ← hmacKeyP cats
  let key ← expandLabelP ck "key" [] kl
  let iv ← expandLabelP ck "iv" [] 12
  let c ← kP (constBytes satsDomain ++ sats ++ constBytes satsPad32)
  let cc ← kP (constBytes catsDomain ++ cats ++ constBytes satsPad32)
  pure (cats ++ sats ++ key ++ iv ++ c ++ cc)

/-- `CATS_0 ‖ SATS_0 ‖ key(kl) ‖ iv(12) ‖ Keccak-256("pqtlsn/sats" ‖ SATS_0) ‖
Keccak-256("pqtlsn/cats" ‖ CATS_0)`. -/
def appStageSpec (kl : Nat) (ms hh : List UInt8) : List UInt8 :=
  let cats := deriveSecret ms "c ap traffic" hh
  let sats := deriveSecret ms "s ap traffic" hh
  cats ++ sats ++ expandLabel cats "key" [] kl ++ expandLabel cats "iv" [] 12 ++ keccak256 (satsDomain ++ sats) ++
    keccak256 (catsDomain ++ cats)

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
  have hclen : (catsDomain ++ C).length = 43 := by simp [C, catsDomain, deriveSecret_length]
  refine PSound.bind (hmacKeyP_sound _ ms) fun mk => ?_
  refine PSound.bind (expandLabelP_sound mk "c ap traffic" _ 32 ms hh (by omega)) fun cats => ?_
  refine PSound.bind (expandLabelP_sound mk "s ap traffic" _ 32 ms hh (by omega)) fun sats => ?_
  refine PSound.bind (hmacKeyP_sound cats C) fun ck => ?_
  refine PSound.bind (expandLabelP_sound ck "key" [] kl C [] hC) fun key => ?_
  refine PSound.bind (expandLabelP_sound ck "iv" [] 12 C [] hC) fun iv => ?_
  refine PSound.bind (kP_sound _ (satsDomain ++ S) (by omega)) fun c => ?_
  refine PSound.bind (kP_sound _ (catsDomain ++ C) (by omega)) fun cc => PSound.pure _ ?_
  intro w hcc hc hiv hkey hck hsats hcats hmk hm hh'
  have k := hmk hm
  have kc : BsDen w cats C := hcats k hh'
  have ks : BsDen w sats S := hsats k hh'
  have kck := hck kc
  have e0 : BsDen w ([] : List Byte) ([] : List UInt8) := ⟨rfl, fun i hi => absurd hi (Nat.not_lt_zero _)⟩
  have hblk := ((BsDen.const w satsDomain).append ks).append (BsDen.const w satsPad32)
  have e : keccak256Block (satsDomain ++ S) = satsDomain ++ S ++ satsPad32 := by
    simp [keccak256Block, hlen, satsPad32, List.append_assoc]
  rw [← e] at hblk
  have hcblk := ((BsDen.const w catsDomain).append kc).append (BsDen.const w satsPad32)
  have ec : keccak256Block (catsDomain ++ C) = catsDomain ++ C ++ satsPad32 := by
    simp [keccak256Block, hclen, satsPad32, List.append_assoc]
  rw [← ec] at hcblk
  exact ((((kc.append ks).append (hkey kck e0)).append (hiv kck e0)).append (hc hblk)).append (hcc hcblk)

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
  refine PFresh.bind (pfresh_kP (((BytesBelow.const _ _).append (hsats.mono (by omega))).append (BytesBelow.const _ _)))
    fun c n7 h7 hc => ?_
  refine PFresh.bind (pfresh_kP (((BytesBelow.const _ _).append (hcats.mono (by omega))).append (BytesBelow.const _ _)))
    fun cc n8 h8 hcc => ?_
  exact PFresh.pure _ fun n9 h9 =>
    ((((((hcats.mono (by omega)).append (hsats.mono (by omega))).append (hkey.mono (by omega))).append
      (hiv.mono (by omega))).append (hc.mono (by omega))).append (hcc.mono h9))

/-- 512 inputs (master secret, then the transcript hash), `140 + kl` output bytes. -/
def appStageProg (kl : Nat) : Prog := program 512 (appStageP kl) fun d => d.flatMap fun x => x.toList

theorem appStageProg_wf (kl : Nat) : (appStageProg kl).Wf = true := PFresh.wf (pfresh_appStageP kl) _

/-- **The emitted application-stage program.** For a key length `kl ≤ 32`, evaluating
`appStageProg kl` from the bits of the master secret `ms` and the transcript hash `hh`, output
`8 i + b` is bit `b` of byte `i` of
`CATS_0 ‖ SATS_0 ‖ key(kl) ‖ iv(12) ‖ Keccak-256("pqtlsn/sats" ‖ SATS_0) ‖
Keccak-256("pqtlsn/cats" ‖ CATS_0)` (RFC 8446 §7.1, §7.3). -/
theorem appStage_eval (kl : Nat) (hkl : kl ≤ 32) (ms hh : List UInt8) (hms : ms.length = 32) (hhh : hh.length = 32) :
    ∀ (i : Nat) (_ : i < 140 + kl) (b : Nat) (_ : b < 8),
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
  have hl : (appStageSpec kl ms hh).length = 140 + kl := by
    simp [appStageSpec, deriveSecret_length, expandLabel, hkdfExpand1, hmac, sha256_length, keccak256]; omega
  exact h.2 i (by rw [h.1, hl]; exact hi) b hb

/-! ## A commitment alone

For an engine whose application stage is composed elsewhere (`pqtlsn_mpc::resumption`): the
program from a 32-byte secret `S` to `Keccak-256(dom ‖ S)` for an 11-byte domain, instantiated at
`"pqtlsn/sats"` (`SATS_0`) and `"pqtlsn/cats"` (`CATS_0`). -/

def commitP (dom : List UInt8) : PB (List Byte) := kP (constBytes dom ++ inBytes 0 32 ++ constBytes satsPad32)

theorem commitP_sound (dom : List UInt8) (hdom : dom.length = 11) (S : List UInt8) (hS : S.length = 32) :
    PSound (commitP dom) fun w d => BsDen w (inBytes 0 32) S → BsDen w d (keccak256 (dom ++ S)) := by
  unfold commitP
  have hlen : (dom ++ S).length = 43 := by simp [hdom, hS]
  refine PSound.mono (kP_sound _ (dom ++ S) (by omega)) fun w d h hs => h ?_
  have hblk := ((BsDen.const w dom).append hs).append (BsDen.const w satsPad32)
  have e : keccak256Block (dom ++ S) = dom ++ S ++ satsPad32 := by
    simp [keccak256Block, hlen, satsPad32, List.append_assoc]
  rw [e]
  exact hblk

theorem pfresh_commitP (dom : List UInt8) : PFresh (commitP dom) 256 fun n d => BytesBelow n d :=
  pfresh_kP (((BytesBelow.const _ _).append (inBytes_below 0 32 256 (by decide))).append (BytesBelow.const _ _))

/-- 256 inputs (the secret), 32 output bytes. -/
def commitProg (dom : List UInt8) : Prog := program 256 (commitP dom) fun d => d.flatMap fun x => x.toList

theorem commitProg_wf (dom : List UInt8) : (commitProg dom).Wf = true := PFresh.wf (pfresh_commitP dom) _

/-- Evaluating `commitProg dom` from the bits of a 32-byte `S`, output `8 i + b` is bit `b` of
byte `i` of `Keccak-256(dom ‖ S)`, for any 11-byte domain. -/
theorem commit_eval (dom : List UInt8) (hdom : dom.length = 11) (S : List UInt8) (hS : S.length = 32) :
    ∀ (i : Nat) (_ : i < 32) (b : Nat) (_ : b < 8),
      ((commitProg dom).outputs.getD (8 * i + b) (Lin.const false)).val ((commitProg dom).eval (bytesInput S)) =
        ((keccak256 (dom ++ S)).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := (commitProg dom).eval (bytesInput S)
  have hin : ∀ t, t < 256 → w t = bytesInput S t :=
    fun t ht => (commitProg dom).eval_input (commitProg_wf dom) _ t ht
  have hm := inBytes_den w 0 S fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [bytesInput, show (8 * (0 + j) + c) / 8 = j by omega, show (8 * (0 + j) + c) % 8 = c by omega]
  rw [hS] at hm
  have h := (commitP_sound dom hdom S hS).program 256 _ w ((commitProg dom).eval_sat (commitProg_wf dom) _) hm
  show ((((commitP dom).run 256).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false)).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  have hl : (keccak256 (dom ++ S)).length = 32 := by simp [keccak256]
  exact h.2 i (by rw [h.1, hl]; exact hi) b hb

/-- The commitment to `SATS_0` alone. -/
def satsCommitProg : Prog := commitProg satsDomain

/-- The commitment to `CATS_0` alone. -/
def catsCommitProg : Prog := commitProg catsDomain

/-- **The emitted commitment program.** Evaluating `satsCommitProg` from the bits of a 32-byte
`S`, output `8 i + b` is bit `b` of byte `i` of `Keccak-256("pqtlsn/sats" ‖ S)`. -/
theorem satsCommit_eval (S : List UInt8) (hS : S.length = 32) :
    ∀ (i : Nat) (_ : i < 32) (b : Nat) (_ : b < 8),
      (satsCommitProg.outputs.getD (8 * i + b) (Lin.const false)).val (satsCommitProg.eval (bytesInput S)) =
        ((keccak256 (satsDomain ++ S)).getD i 0).toBitVec.getLsbD b :=
  commit_eval satsDomain rfl S hS

/-- **The emitted client-secret commitment program.** Evaluating `catsCommitProg` from the bits of
a 32-byte `S`, output `8 i + b` is bit `b` of byte `i` of `Keccak-256("pqtlsn/cats" ‖ S)`. -/
theorem catsCommit_eval (S : List UInt8) (hS : S.length = 32) :
    ∀ (i : Nat) (_ : i < 32) (b : Nat) (_ : b < 8),
      (catsCommitProg.outputs.getD (8 * i + b) (Lin.const false)).val (catsCommitProg.eval (bytesInput S)) =
        ((keccak256 (catsDomain ++ S)).getD i 0).toBitVec.getLsbD b :=
  commit_eval catsDomain rfl S hS

end PqTlsn.Circuit.AppStage
