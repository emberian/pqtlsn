import PqTlsn.Circuit.KeyScheduleGated

/-! # `PqTlsn.Circuit.KeyScheduleWired`: the gated key schedule chained by its wiring

`KeyScheduleGated.schedule_rfc8446` chains H2, Ms, A1 and A2 **by value**: each stage's input is
written from the previous stage's specification, and H1 is the separate `KeySchedule.h1_eval`. Which
output slice of a stage feeds which input of the next is Rust (`crates/pqtlsn-mpc/src/kschedule.rs`,
`session/party.rs`), checked there only by `tests::the_five_stages_compute_rfc_8446` (review of the
gated schedule, L1 and L2).

This file states the chain **by wiring**. `h2In`, `msIn`, `a1In`, `a2In` and `clientKeys` take a
stage's raw outputs and build the next stage's input with exactly the slices the Rust takes (written
`slice o a b` for `out[a..b]`, with the Rust line quoted on each), and `stateOfBits` is
`kschedule::state_from_bits`. `schedule_wired` then starts from **H1's program** evaluated on the
parties' rounded shares and `H(ek)`, runs the five emitted programs each on the input the previous
one's outputs give, and concludes that every opened value, every kept value the session reads, and the
client write key are RFC 8446's, and every flag is clear.

What remains Rust and is not stated here: that `Builder::carried` maps a stage's carried handles in
order onto its first carried inputs (`garble::Stage`), and that `instantiate` evaluates the emitted
program as `Prog.eval` does (`xorand::tests::every_artifact_matches_its_pin` ties the artifacts to the
Lean emitter).
-/

namespace PqTlsn.Circuit.KeyScheduleWired

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Kdf PqTlsn.Circuit.KeySchedule
open PqTlsn.Spec.Kdf PqTlsn.Spec.Sha256 PqTlsn.Spec.Keccak PqTlsn.Circuit.AppStage
open PqTlsn.Circuit.KeyScheduleGated PqTlsn.Circuit.Handshake

set_option autoImplicit false

/-- `out[a..b]`. -/
def slice (o : List Bool) (a b : Nat) : List Bool := (o.drop a).take (b - a)

/-- `kschedule::state_from_bits`: word `i` bit `j` at `32 i + j`. -/
def stateOfBits (b : List Bool) : Vector UInt32 8 :=
  Vector.ofFn fun i : Fin 8 =>
    UInt32.ofBitVec ((BitVec.ofBoolListLE ((List.range 32).map fun j => b.getD (32 * i.val + j) false)).setWidth 32)

theorem slice_eq (x z w : List Bool) (a b : Nat) (hx : x.length = a) (hz : z.length = b - a) :
    slice (x ++ (z ++ w)) a b = z := by
  unfold slice
  rw [List.drop_left' hx, List.take_left' hz]

theorem slice_eq' (x z w : List Bool) (a b : Nat) (hx : x.length = a) (hz : z.length = b - a) :
    slice (x ++ z ++ w) a b = z := by
  rw [List.append_assoc]; exact slice_eq x z w a b hx hz

theorem slice_last (x z : List Bool) (a b : Nat) (hx : x.length = a) (hz : z.length = b - a) :
    slice (x ++ z) a b = z := by
  unfold slice
  rw [List.drop_left' hx, List.take_of_length_le (by omega)]

theorem slice_first (z w : List Bool) (b : Nat) (hz : z.length = b) : slice (z ++ w) 0 b = z := by
  unfold slice
  rw [List.drop_zero, Nat.sub_zero, List.take_left' hz]

theorem stateOfBits_stateBits (H : Vector UInt32 8) (r : List Bool) : stateOfBits (stateBits H ++ r) = H := by
  apply Vector.ext
  intro i hi
  simp only [stateOfBits, Vector.getElem_ofFn]
  apply UInt32.toBitVec_inj.mp
  apply BitVec.eq_of_getLsbD_eq
  intro j hj
  rw [UInt32.toBitVec_ofBitVec, BitVec.getLsbD_setWidth, BitVec.getLsbD_ofBoolListLE]
  have hlt : 32 * i + j < 256 := by omega
  simp only [List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hj, Option.map_some,
    Option.getD_some, hj, decide_true, Bool.true_and]
  rw [List.getElem?_append_left (by rw [stateBits_length]; exact hlt)]
  simp only [stateBits, List.getElem?_map, List.getElem?_range hlt, Option.map_some, Option.getD_some]
  have e1 : (32 * i + j) / 32 = i := by omega
  have e2 : (32 * i + j) % 32 = j := by omega
  rw [e1, e2, List.getD_eq_getElem?_getD, Vector.getElem?_toList]
  simp [hi]

theorem stateOfBits_stateBits' (H : Vector UInt32 8) : stateOfBits (stateBits H) = H := by
  simpa using stateOfBits_stateBits H []

/-! ## The wiring, as the session does it -/

/-- H2's input (`h2_stage`, `ks_handshake`): `b.carried(256)` is `o1.kept()` = H1's `out[256..512]`
(`IV2(HS)`); then the prover's digests and each seat's, all `h2_digests(state_from_bits(o1.public(0)))`,
H1's `out[..256]` being `IV1(HS)`. -/
def h2In (copies : Nat) (o1 : List Bool) (hh1 : List UInt8) : List Bool :=
  let d := h2Digests (stateOfBits (slice o1 0 256)) hh1
  slice o1 256 512 ++ d ++ seatCopies copies d

/-- H2 keeps `out[..512] ++ out[768..1024]` (`h2_stage`: `keep = out[..512]; keep.extend(&out[768..1024])`). -/
def h2Keep (o2 : List Bool) : List Bool := slice o2 0 512 ++ slice o2 768 1024

/-- Ms's input (`ms_stage(c, o2.kept())`): `secrets = b.carried(512)` (the first 512 carried handles,
`keep[..512]`), then `x = b.carried(256)` (`keep[512..768]`); `x ‖ mine ‖ secrets ‖ seats`, the digest
`ms_digest(state_from_bits(o2.public(0)))`, H2's output 0 being `out[512..768]`. -/
def msIn (copies : Nat) (o2 : List Bool) : List Bool :=
  let d := msDigest (stateOfBits (slice o2 512 768))
  slice (h2Keep o2) 512 768 ++ d ++ slice (h2Keep o2) 0 512 ++ seatCopies copies d

/-- A1's input (`a1_stage(c, &iv2_ms)`, `iv2_ms = o3.kept()` = Ms's `out[256..512]`): the digests
`a1_digests(state_from_bits(o3.public(1)))`, Ms's output 1 being `out[..256]`. -/
def a1In (copies : Nat) (o3 : List Bool) (hh2 : List UInt8) : List Bool :=
  let d := a1Digests (stateOfBits (slice o3 0 256)) hh2
  slice o3 256 512 ++ d ++ seatCopies copies d

/-- A1 keeps `cats ‖ iv2 ‖ sats` = `out[..256] ++ out[768..1024] ++ out[256..512]`. -/
def a1Keep (o4 : List Bool) : List Bool := slice o4 0 256 ++ slice o4 768 1024 ++ slice o4 256 512

/-- A2's input (`a2_stage(c, &o4.kept()[256..512])`): the digests `a2_digests(state_from_bits(iv1))`,
`iv1` being A1's `out[512..768]` (`o4.public(seats + 1)`). -/
def a2In (copies : Nat) (o4 : List Bool) : List Bool :=
  let d := a2Digests (stateOfBits (slice o4 512 768))
  slice (a1Keep o4) 256 512 ++ d ++ seatCopies copies d

/-- The keys the session hands to the record layer (`ks_application_keys`):
`o4.kept()[..256] ++ o5.kept()`, A2 keeping `out[..352]`. -/
def clientKeys (o4 o5 : List Bool) : List Bool := slice (a1Keep o4) 0 256 ++ slice o5 0 352

theorem stateLins_length (h : Vector Word 8) : (stateLins h).length = 256 := by
  simp [stateLins, List.length_flatMap]
  rw [List.map_const', Vector.length_toList]
  rfl

theorem ppure_run_val {α : Type} (a : α) (n : Nat) : ((pure a : PB α).run n).val = a := rfl

/-- H1's outputs on the parties' rounded shares `rs` and `H(ek)`. -/
def h1Outs (k n : Nat) (rs : Nat → Nat → Nat) (ekh : List UInt8) : List Bool :=
  (h1Prog k n).outputs.map fun o => o.val ((h1Prog k n).eval (hsInput k n rs ekh []))

theorem h1Outs_eq (k n : Nat) (rs : Nat → Nat → Nat) (ekh : List UInt8) (hekh : ekh.length = 32) :
    h1Outs k n rs ekh = h1Spec (msgOf k n rs) ekh := by
  have hlen : (h1Prog k n).outputs.length = 512 := by
    show ((h1P k n).run (shareBits k n + 256)).val.length = 512
    simp only [h1P, pbind_run, ppure_run_val]
    simp only [keyLins, List.length_append, stateLins_length]
  have hspec : (h1Spec (msgOf k n rs) ekh).length = 512 := by simp [h1Spec, keyBits, stateBits_length]
  apply List.ext_getElem (by simp [h1Outs, hlen, hspec])
  intro t h1 h2
  have ht : t < 512 := by simpa [h1Outs, hlen] using h1
  have := h1_eval k n rs ekh hekh t ht
  simp only [h1Outs, List.getElem_map]
  simp only [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h2,
    List.getElem?_eq_getElem (show t < (h1Prog k n).outputs.length by rw [hlen]; exact ht),
    Option.getD_some] at this
  exact this

/-- **The five gated stages chained by their wiring are RFC 8446's key schedule.** H1's program on
the parties' rounded shares (decoding to the ML-KEM message `m`) and `H(ek)` gives `HS`; each later
program runs on the input the session builds from the previous stage's outputs (`h2In` .. `a2In`, the
digests every party computes from the opened `IV1`). Then: H1 opens `IV1(HS)`; H2 opens `IV1(D)`; Ms
opens `CHTS ‖ SHTS` (transcript hash `hh1`) and `IV1(MS)`; A1 opens `IV1(CATS_0)` and outputs `SATS_0`
(transcript hash `hh2`) and its commitment to the release; the client write keys the session uses are
`CATS_0 ‖ key ‖ iv` (RFC 8446 §7.1, §7.3); and every flag (each gated program's last output) is
clear. -/
theorem schedule_wired (k n copies : Nat) (rs : Nat → Nat → Nat) (ekh hh1 hh2 : List UInt8)
    (hekh : ekh.length = 32) :
    let HS := hkdfExtract earlyDerived ((sha3_512 (msgOf k n rs ++ ekh)).take 32)
    let D := deriveSecret HS "derived" (sha256 [])
    let MS := hkdfExtract D (List.replicate 32 0)
    let CATS := deriveSecret MS "c ap traffic" hh2
    let SATS := deriveSecret MS "s ap traffic" hh2
    let o1 := h1Outs k n rs ekh
    let o2 := outs (h2G copies) (h2In copies o1 hh1)
    let o3 := outs (msG copies) (msIn copies o2)
    let o4 := outs (a1G copies) (a1In copies o3 hh2)
    let o5 := outs (a2G copies) (a2In copies o4)
    slice o1 0 256 = stateBits (ivIn HS) ∧
      slice o2 512 768 = stateBits (ivIn D) ∧
      slice o3 512 1024 = bytesBits (deriveSecret HS "c hs traffic" hh1) ++ bytesBits (deriveSecret HS "s hs traffic" hh1) ∧
      slice o3 0 256 = stateBits (ivIn MS) ∧
      slice o4 512 768 = stateBits (ivIn CATS) ∧
      slice o4 256 512 = bytesBits SATS ∧
      slice o4 1024 1280 = bytesBits (keccak256 (satsDomain ++ SATS)) ∧
      clientKeys o4 o5 = bytesBits CATS ++ bytesBits (expandLabel CATS "key" [] 32) ++ bytesBits (expandLabel CATS "iv" [] 12) ∧
      o2.getLast? = some false ∧ o3.getLast? = some false ∧ o4.getLast? = some false ∧ o5.getLast? = some false := by
  intro HS D MS CATS SATS o1 o2 o3 o4 o5
  have hHS : HS.length = 32 := hkdfExtract_length _ _
  have hC : CATS.length = 32 := deriveSecret_length _ _ _
  have hS : SATS.length = 32 := deriveSecret_length _ _ _
  have hsl : ∀ H : Vector UInt32 8, (stateBits H).length = 256 := stateBits_length
  have hbl : ∀ bs : List UInt8, bs.length = 32 → (bytesBits bs).length = 256 := fun bs h => by
    rw [bytesBits_length, h]
  obtain ⟨c2, c3, c4, c5⟩ := schedule_rfc8446 copies HS hh1 hh2 hHS
  generalize hT0 : bytesBits (deriveSecret HS "c hs traffic" hh1) ++ bytesBits (deriveSecret HS "s hs traffic" hh1) = hsT
    at c2 c3 ⊢
  have hT : hsT.length = 512 := by
    rw [← hT0, List.length_append, hbl _ (deriveSecret_length _ _ _), hbl _ (deriveSecret_length _ _ _)]
  -- H1
  have e1 : o1 = stateBits (ivIn HS) ++ stateBits (ivOut HS) := h1Outs_eq k n rs ekh hekh
  have s1a : slice o1 0 256 = stateBits (ivIn HS) := by
    rw [e1]; exact slice_first _ _ 256 (hsl _)
  have s1b : slice o1 256 512 = stateBits (ivOut HS) := by
    rw [e1]; exact slice_last _ _ 256 512 (hsl _) (hsl _)
  -- H2
  have e2 : o2 = hsT ++ stateBits (ivIn D) ++ stateBits (ivOut D) ++ [false] := by
    show outs (h2G copies) (h2In copies o1 hh1) = _
    unfold h2In
    rw [s1a, s1b, stateOfBits_stateBits']
    exact c2
  have s2a : slice o2 512 768 = stateBits (ivIn D) := by
    rw [e2, List.append_assoc, List.append_assoc]; exact slice_eq _ _ _ 512 768 hT (hsl _)
  have s2b : slice o2 0 512 = hsT := by
    rw [e2, List.append_assoc, List.append_assoc]; exact slice_first _ _ 512 hT
  have s2c : slice o2 768 1024 = stateBits (ivOut D) := by
    rw [e2, List.append_assoc]
    exact slice_eq _ _ _ 768 1024 (by rw [List.length_append, hT, hsl]) (hsl _)
  have s2k : h2Keep o2 = hsT ++ stateBits (ivOut D) := by
    unfold h2Keep; rw [s2b, s2c]
  -- Ms
  have e3 : o3 = stateBits (ivIn MS) ++ stateBits (ivOut MS) ++ hsT ++ [false] := by
    show outs (msG copies) (msIn copies o2) = _
    unfold msIn
    rw [s2a, s2k, stateOfBits_stateBits', slice_last _ _ 512 768 hT (hsl _), slice_first _ _ 512 hT]
    exact c3
  have s3a : slice o3 512 1024 = hsT := by
    rw [e3, List.append_assoc]
    exact slice_eq _ _ _ 512 1024 (by rw [List.length_append, hsl, hsl]) hT
  have s3b : slice o3 0 256 = stateBits (ivIn MS) := by
    rw [e3, List.append_assoc, List.append_assoc]; exact slice_first _ _ 256 (hsl _)
  have s3c : slice o3 256 512 = stateBits (ivOut MS) := by
    rw [e3, List.append_assoc, List.append_assoc]; exact slice_eq _ _ _ 256 512 (hsl _) (hsl _)
  -- A1
  generalize hcom0 : bytesBits (keccak256 (satsDomain ++ SATS)) = com at c4 ⊢
  have hcom : com.length = 256 := by
    rw [← hcom0, bytesBits_length]; simp [keccak256]
  have e4 : o4 = bytesBits CATS ++ (bytesBits SATS ++ (stateBits (ivIn CATS) ++ (stateBits (ivOut CATS) ++
      (com ++ [false])))) := by
    show outs (a1G copies) (a1In copies o3 hh2) = _
    unfold a1In
    rw [s3b, s3c, stateOfBits_stateBits', c4]
    simp only [List.append_assoc]
    rfl
  have l1 : (bytesBits CATS ++ bytesBits SATS).length = 512 := by rw [List.length_append, hbl _ hC, hbl _ hS]
  have l2 : (bytesBits CATS ++ bytesBits SATS ++ stateBits (ivIn CATS)).length = 768 := by
    rw [List.length_append, l1, hsl]
  have l3 : (bytesBits CATS ++ bytesBits SATS ++ stateBits (ivIn CATS) ++ stateBits (ivOut CATS)).length = 1024 := by
    rw [List.length_append, l2, hsl]
  have s4a : slice o4 512 768 = stateBits (ivIn CATS) := by
    rw [e4, ← List.append_assoc]; exact slice_eq _ _ _ 512 768 l1 (hsl _)
  have s4b : slice o4 256 512 = bytesBits SATS := by
    rw [e4]; exact slice_eq _ _ _ 256 512 (hbl _ hC) (hbl _ hS)
  have s4c : slice o4 1024 1280 = com := by
    rw [e4, ← List.append_assoc, ← List.append_assoc, ← List.append_assoc]
    exact slice_eq _ _ _ 1024 1280 l3 hcom
  have s4d : slice o4 0 256 = bytesBits CATS := by
    rw [e4]; exact slice_first _ _ 256 (hbl _ hC)
  have s4e : slice o4 768 1024 = stateBits (ivOut CATS) := by
    rw [e4, ← List.append_assoc, ← List.append_assoc]; exact slice_eq _ _ _ 768 1024 l2 (hsl _)
  have s4k : a1Keep o4 = bytesBits CATS ++ stateBits (ivOut CATS) ++ bytesBits SATS := by
    unfold a1Keep; rw [s4d, s4e, s4b]
  -- A2
  generalize hkey0 : bytesBits (expandLabel CATS "key" [] 32) ++ bytesBits (expandLabel CATS "iv" [] 12) = kiv at c5 ⊢
  have hkl : kiv.length = 352 := by
    have := a2Spec_length CATS
    rw [← hkey0]; simpa [a2Spec] using this
  have e5 : o5 = kiv ++ [false] := by
    show outs (a2G copies) (a2In copies o4) = _
    unfold a2In
    rw [s4a, s4k, stateOfBits_stateBits', slice_eq' _ _ _ 256 512 (hbl _ hC) (hsl _)]
    exact c5
  have s5 : slice o5 0 352 = kiv := by rw [e5]; exact slice_first _ _ 352 hkl
  refine ⟨s1a, s2a, ?_, s3b, s4a, s4b, s4c, ?_, ?_, ?_, ?_, ?_⟩
  · exact s3a
  · unfold clientKeys
    rw [s4k, s5, ← hkey0, show slice (bytesBits CATS ++ stateBits (ivOut CATS) ++ bytesBits SATS) 0 256 =
      bytesBits CATS by rw [List.append_assoc]; exact slice_first _ _ 256 (hbl _ hC), List.append_assoc]
  · rw [e2]; simp
  · rw [e3]; simp
  · rw [e4]; simp
  · rw [e5]; simp

end PqTlsn.Circuit.KeyScheduleWired
