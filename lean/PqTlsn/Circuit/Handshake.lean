import PqTlsn.Circuit.Kdf
import PqTlsn.Circuit.Keccak
import PqTlsn.Circuit.Decode

/-! # `PqTlsn.Circuit.Handshake` — the handshake stage (ML-KEM groups, SHA-256) as one program

From the parties' rounded shares of the 256 coefficients of `w = v - sᵀu`, the public `H(ek)`
and the public transcript hash through `ServerHello`:

* `m`: per coefficient one call of the decode circuit (`decode_rounded_n{n+1}_k{k+2}`), bit `i`
  of `m` the XOR of the top two bits of the sum of the rounded shares (`decode_circuit_eval`;
  under the `Clear` margin it is the FIPS 203 decode bit, `decode_n2_k6` etc.);
* `K = G(m ‖ H(ek))[0..32]` (FIPS 203 decapsulation without re-encryption): one call of
  `keccak_f1600` on the SHA3-512 block;
* `HS = HKDF-Extract(Derive-Secret(Early Secret, "derived", ""), K)`, `CHTS`, `SHTS`, and the
  master secret `HKDF-Extract(Derive-Secret(HS, "derived", ""), 0)` (RFC 8446 §7.1), all by the
  SHA-256 programs of `PqTlsn.Circuit.Kdf`.

`handshake_eval` states that evaluating the emitted program gives `CHTS ‖ SHTS ‖ MS` of
`hsSpec`. -/

namespace PqTlsn.Circuit.Handshake

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Kdf
open PqTlsn.Circuit.Keccak (keccakCircuit keccakInput keccak_circuit_eval)
open PqTlsn.Circuit.Decode (decodeCircuit decodeInput decode_circuit_eval)
open PqTlsn.Spec.Keccak (State leLane sha3_512Block sha3_512 keccakF)
open PqTlsn.Spec.Kdf (sha256 hkdfExtract deriveSecret earlyDerived)

set_option autoImplicit false

/-! ## The specification -/

/-- The message bit of coefficient `i` from the rounded shares `rs p i` of `n + 1` parties
(`k + 2` bits each): the XOR of the top two bits of their sum modulo `2^(k+2)`. -/
def mbit (k n : Nat) (rs : Nat → Nat → Nat) (i : Nat) : Bool :=
  let s := ((List.range (n + 1)).map fun p => rs p i).sum % 2 ^ (k + 2)
  s.testBit (k + 1) ^^ s.testBit k

/-- A byte from eight bits, least significant first. -/
def byteOf (f : Nat → Bool) : UInt8 :=
  UInt8.ofBitVec ((BitVec.ofBoolListLE ((List.range 8).map f)).setWidth 8)

/-- The 32 message bytes (FIPS 203 `ByteEncode_1`: bit `i` is bit `i mod 8` of byte `i / 8`). -/
def msgOf (k n : Nat) (rs : Nat → Nat → Nat) : List UInt8 :=
  (List.range 32).map fun t => byteOf fun b => mbit k n rs (8 * t + b)

/-- RFC 8446 §7.1 on the ML-KEM shared secret `K = G(m ‖ H(ek))[0..32]`:
`CHTS ‖ SHTS ‖ master secret`. -/
def hsSpec (m ekh hh : List UInt8) : List UInt8 :=
  let K := (sha3_512 (m ++ ekh)).take 32
  let hs := hkdfExtract earlyDerived K
  deriveSecret hs "c hs traffic" hh ++ deriveSecret hs "s hs traffic" hh ++
    hkdfExtract (deriveSecret hs "derived" (sha256 [])) (List.replicate 32 0)

/-! ## Repetition in programs -/

def forP {α β : Type} (f : α → PB β) : List α → PB (List β)
  | [] => pure []
  | a :: as => do
    let b ← f a
    let bs ← forP f as
    pure (b :: bs)

theorem PSound.forP {α β : Type} (f : α → PB β) (P : α → (Nat → Bool) → β → Prop)
    (hf : ∀ a, PSound (f a) (P a)) : ∀ as : List α, PSound (forP f as) fun w l =>
      l.length = as.length ∧ ∀ (k : Nat) (hk : k < as.length) (d : β), P as[k] w (l.getD k d)
  | [] => PSound.pure _ fun _ => ⟨rfl, fun _ hk => absurd hk (Nat.not_lt_zero _)⟩
  | a :: as => by
    refine PSound.bind (hf a) fun b => PSound.bind (PSound.forP f P hf as) fun bs => PSound.pure _ ?_
    intro w hbs hb
    refine ⟨by simp [hbs.1], fun k hk d => ?_⟩
    cases k with
    | zero => simpa using hb
    | succ k => simpa using hbs.2 k (by simpa using hk) d

theorem pfresh_forP {α β : Type} (f : α → PB β) {k : Nat} (V : Nat → β → Prop)
    (hV : ∀ n n' b, n ≤ n' → V n b → V n' b) :
    ∀ as : List α, (∀ a ∈ as, PFresh (f a) k V) → PFresh (forP f as) k fun n l => ∀ b ∈ l, V n b
  | [], _ => PFresh.pure _ fun _ _ _ hb => absurd hb List.not_mem_nil
  | a :: as, hf => by
    refine PFresh.bind (hf a (List.mem_cons_self ..)) fun b n hkn hb => ?_
    refine PFresh.bind ((pfresh_forP f V hV as fun a' ha' => hf a' (List.mem_cons_of_mem _ ha')).weaken hkn)
      fun bs n' hnn' hbs => ?_
    refine PFresh.pure _ fun n'' hn'' b' hb' => ?_
    rcases List.mem_cons.mp hb' with rfl | hm
    · exact hV _ _ _ (by omega) hb
    · exact hV _ _ _ hn'' (hbs b' hm)

/-! ## The program -/

/-- Party `p`'s bit `j` of coefficient `i` is input wire `(256 p + i)(k + 2) + j`. -/
def shareWire (k p i j : Nat) : Nat := (256 * p + i) * (k + 2) + j

def decodeName (k n : Nat) : String := s!"decode_rounded_n{n + 1}_k{k + 2}"

/-- The decode call of coefficient `i`: party-major, as `decodeInput` lays them out. -/
def decodeIns (k n i : Nat) : List Lin :=
  (List.range ((k + 2) * (n + 1))).map fun t => Lin.wire (shareWire k (t / (k + 2)) i (t % (k + 2)))

def decodeP (k n i : Nat) : PB Lin := do
  let o ← callP (decodeName k n) (decodeCircuit k n) (decodeIns k n i)
  pure (o.getD 0 (Lin.const false))

/-- The SHA3-512 input lanes of a 72-byte block of byte forms, as `keccakInput` lays them out. -/
def laneIns (blk : List Byte) : List Lin :=
  (List.range 1600).map fun t =>
    if t < 576 then (blk.getD (t / 8) zeroB)[t % 8]'(Nat.mod_lt _ (by decide)) else Lin.const false

def gP (blk : List Byte) : PB (List Byte) := do
  let o ← callP "keccak_f1600" keccakCircuit (laneIns blk)
  pure ((List.range 32).map fun t => Vector.ofFn fun b : Fin 8 => o.getD (8 * t + b.val) (Lin.const false))

/-- The program for `n + 1` parties and `k + 2`-bit rounded shares. The input bytes of `H(ek)`
start at byte `ekBase k n`, those of the transcript hash 32 bytes later. -/
def ekBase (k n : Nat) : Nat := 32 * (k + 2) * (n + 1)

def hsP (k n : Nat) : PB (List Byte) := do
  let ms ← forP (decodeP k n) (List.range 256)
  let m : List Byte := (List.range 32).map fun t => Vector.ofFn fun b : Fin 8 => ms.getD (8 * t + b.val) (Lin.const false)
  let K ← gP (m ++ inBytes (ekBase k n) 32 ++ constBytes ([0x06] ++ List.replicate 6 0 ++ [0x80]))
  let salt ← hmacKeyP (constBytes earlyDerived)
  let hs ← hmacP salt K
  let hk ← hmacKeyP hs
  let chts ← expandLabelP hk "c hs traffic" (inBytes (ekBase k n + 32) 32) 32
  let shts ← expandLabelP hk "s hs traffic" (inBytes (ekBase k n + 32) 32) 32
  let derived ← expandLabelP hk "derived" (constBytes (sha256 [])) 32
  let dk ← hmacKeyP derived
  let master ← hmacP dk (constBytes (List.replicate 32 0))
  pure (chts ++ shts ++ master)

/-! ## Soundness of the calls -/

theorem decodeCircuit_inputs (k n : Nat) : (decodeCircuit k n).inputs = (k + 2) * (n + 1) := rfl
theorem keccakCircuit_inputs : keccakCircuit.inputs = 1600 := rfl

/-- The shares of coefficient `i`, party by party. -/
def coefShares (n : Nat) (rs : Nat → Nat → Nat) (i : Nat) : List Nat := (List.range (n + 1)).map fun p => rs p i

theorem decodeP_sound (k n i : Nat) (rs : Nat → Nat → Nat) :
    PSound (decodeP k n i) fun w o =>
      (∀ p, p ≤ n → ∀ j, j < k + 2 → w (shareWire k p i j) = (rs p i).testBit j) → o.val w = mbit k n rs i := by
  unfold decodeP
  refine PSound.bind (PSound.call _ _ _) fun outs => PSound.pure _ ?_
  intro w hout hw
  rw [hout 0, callValue, eval_congr (decodeCircuit k n) (y := decodeInput (k + 2) (coefShares n rs i)) fun t ht => ?_]
  · rw [decode_circuit_eval k n _ (by simp [coefShares])]
    rfl
  · rw [decodeCircuit_inputs] at ht
    have hp : t / (k + 2) ≤ n := by
      have := Nat.div_lt_of_lt_mul ht; omega
    simp only [decodeIns, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range ht, Option.map_some,
      Option.getD_some, Lin.val_wire, decodeInput, coefShares]
    rw [hw _ hp _ (Nat.mod_lt _ (by omega))]
    simp [List.getElem?_range (show t / (k + 2) < n + 1 by omega)]

theorem leLane_bit (b : List UInt8) (i j : Nat) (hj : j < 64) :
    (leLane b i).toBitVec.getLsbD j = (b.getD (8 * i + j / 8) 0).toBitVec.getLsbD (j % 8) := by
  simp only [leLane, UInt64.toBitVec_ofBitVec, BitVec.getLsbD_setWidth, BitVec.getLsbD_ofBoolListLE]
  simp [hj]

theorem gP_sound (blk : List Byte) (msg : List UInt8) (hm : msg.length ≤ 70) :
    PSound (gP blk) fun w K => BsDen w blk (sha3_512Block msg) → BsDen w K ((sha3_512 msg).take 32) := by
  unfold gP
  refine PSound.bind (PSound.call _ _ _) fun o => PSound.pure _ ?_
  intro w hout hb
  let S : State := Vector.ofFn fun i => if i.val < 9 then leLane (sha3_512Block msg) i.val else 0
  refine ⟨by simp [sha3_512], fun t ht => ?_⟩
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
    simp only [sha3_512, List.getElem?_take, show t < 32 from ht', ite_true, List.getElem?_map,
      List.getElem?_range (show t < 64 by omega), Option.map_some, Option.getD_some]
    rw [u8bit _ _ hc, Nat.testBit_div_two_pow, getElem!_pos (keccakF S) (t / 8) hl, Nat.add_comm c]
    rfl
  · rw [keccakCircuit_inputs] at hu
    simp only [laneIns, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hu, Option.map_some,
      Option.getD_some, keccakInput, hu, ↓reduceDIte]
    have hlen : (sha3_512Block msg).length = 72 := by simp [sha3_512Block]; omega
    by_cases h576 : u < 576
    · simp only [h576, ↓reduceIte]
      have hlane : u / 64 < 9 := by omega
      have e : S[u / 64]'(by omega) = leLane (sha3_512Block msg) (u / 64) := by simp [S, hlane]
      rw [e, leLane_bit _ _ _ (Nat.mod_lt _ (by decide)),
        show 8 * (u / 64) + u % 64 / 8 = u / 8 by omega, show u % 64 % 8 = u % 8 by omega]
      have hu8 : u / 8 < blk.length := by rw [hb.1, hlen]; omega
      have := hb.2 (u / 8) hu8 (u % 8) (Nat.mod_lt _ (by decide))
      simpa [List.getD_eq_getElem?_getD] using this
    · simp only [h576, ↓reduceIte, Lin.val_const]
      have e : S[u / 64]'(by omega) = 0 := by simp [S, show ¬ u / 64 < 9 by omega]
      rw [e]; simp

/-! ## The stage -/

theorem byteOf_bit (f : Nat → Bool) (b : Nat) (hb : b < 8) : (byteOf f).toBitVec.getLsbD b = f b := by
  simp only [byteOf, UInt8.toBitVec_ofBitVec, BitVec.getLsbD_setWidth, BitVec.getLsbD_ofBoolListLE]
  simp [hb]

theorem deriveSecret_length (s : List UInt8) (l : String) (h : List UInt8) : (deriveSecret s l h).length = 32 := by
  simp [deriveSecret, PqTlsn.Spec.Kdf.expandLabel, PqTlsn.Spec.Kdf.hkdfExpand1, PqTlsn.Spec.Kdf.hmac, sha256_length]

theorem hkdfExtract_length (s i : List UInt8) : (hkdfExtract s i).length = 32 := by
  simp [hkdfExtract, PqTlsn.Spec.Kdf.hmac, sha256_length]

theorem earlyDerived_length : earlyDerived.length = 32 := deriveSecret_length _ _ _

theorem hsP_sound (k n : Nat) (rs : Nat → Nat → Nat) (ekh hh : List UInt8) (hekh : ekh.length = 32) :
    PSound (hsP k n) fun w d =>
      (∀ p, p ≤ n → ∀ i, i < 256 → ∀ j, j < k + 2 → w (shareWire k p i j) = (rs p i).testBit j) →
      BsDen w (inBytes (ekBase k n) 32) ekh → BsDen w (inBytes (ekBase k n + 32) 32) hh →
      BsDen w d (hsSpec (msgOf k n rs) ekh hh) := by
  unfold hsP
  have hmsg : (msgOf k n rs ++ ekh).length ≤ 70 := by simp [msgOf, hekh]
  let K := (sha3_512 (msgOf k n rs ++ ekh)).take 32
  let HS := hkdfExtract earlyDerived K
  let D := deriveSecret HS "derived" (sha256 [])
  refine PSound.bind (PSound.forP _ (fun i w o => (∀ p, p ≤ n → ∀ j, j < k + 2 →
    w (shareWire k p i j) = (rs p i).testBit j) → o.val w = mbit k n rs i) (decodeP_sound k n · rs) _) fun ms => ?_
  refine PSound.bind (gP_sound _ (msgOf k n rs ++ ekh) hmsg) fun Kf => ?_
  refine PSound.bind (hmacKeyP_sound _ earlyDerived) fun salt => ?_
  refine PSound.bind (hmacP_sound salt Kf earlyDerived K (by rw [earlyDerived_length]; omega)) fun hs => ?_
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
  intro w hmaster hdk hderived hshts hchts hhk hhs hsalt hK hms hw hekhw hhw
  -- The message bytes.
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
  have e : sha3_512Block (msgOf k n rs ++ ekh) =
      msgOf k n rs ++ ekh ++ ([0x06] ++ List.replicate 6 0 ++ [0x80]) := by
    simp [sha3_512Block, hl, List.append_assoc]
  have hblk' := hblk
  rw [← e] at hblk'
  have kK := hK hblk'
  have kSalt := hsalt (BsDen.const w earlyDerived)
  have kHS := hhs kSalt kK
  have kHK := hhk kHS
  have e : BsDen w ([] : List Byte) ([] : List UInt8) := ⟨rfl, fun i hi => absurd hi (Nat.not_lt_zero _)⟩
  have kD := hderived kHK (BsDen.const w (sha256 []))
  exact ((hchts kHK hhw).append (hshts kHK hhw)).append (hmaster (hdk kD) (BsDen.const w _))

/-! ## Well-formedness -/

/-- Number of share input wires. -/
def shareBits (k n : Nat) : Nat := 256 * (k + 2) * (n + 1)

theorem shareWire_lt (k n p i j : Nat) (hp : p ≤ n) (hi : i < 256) (hj : j < k + 2) :
    shareWire k p i j < shareBits k n := by
  unfold shareWire shareBits
  have h1 : (256 * p + i + 1) * (k + 2) ≤ (256 * (n + 1)) * (k + 2) := Nat.mul_le_mul_right _ (by omega)
  rw [Nat.add_mul] at h1
  rw [show 256 * (k + 2) * (n + 1) = 256 * (n + 1) * (k + 2) by
    rw [Nat.mul_assoc, Nat.mul_comm (k + 2), ← Nat.mul_assoc]]
  omega

theorem pfresh_decodeP (k n i : Nat) (hi : i < 256) :
    PFresh (decodeP k n i) (shareBits k n) fun m o => o.below m = true := by
  unfold decodeP
  refine PFresh.bind (PFresh.call _ _ fun l hl => ?_) fun o m _ ho => PFresh.pure _ fun m' hm' => ?_
  · simp only [decodeIns, List.mem_map, List.mem_range] at hl
    obtain ⟨t, ht, rfl⟩ := hl
    have hp : t / (k + 2) ≤ n := by have := Nat.div_lt_of_lt_mul ht; omega
    simp only [Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true, decide_eq_true_eq]
    exact shareWire_lt k n _ _ _ hp hi (Nat.mod_lt _ (by omega))
  · simp only [List.getD_eq_getElem?_getD]
    cases hg : o[0]? with
    | none => rfl
    | some x => exact Lin.below_mono (ho x (List.mem_of_getElem? hg)) hm'

theorem pfresh_gP {blk : List Byte} {k : Nat} (hb : BytesBelow k blk) :
    PFresh (gP blk) k fun m d => BytesBelow m d := by
  unfold gP
  refine PFresh.bind (PFresh.call _ _ fun l hl => ?_) fun o m _ ho => PFresh.pure _ fun m' hm' x hx c hc => ?_
  · simp only [laneIns, List.mem_map, List.mem_range] at hl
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

theorem pfresh_hsP (k n : Nat) : PFresh (hsP k n) (shareBits k n + 512) fun m d => BytesBelow m d := by
  unfold hsP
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
  have hhh := inBytes_below (ekBase k n + 32) 32 n1 (by omega)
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

/-! ## The emitted handshake programs -/

/-- `shareBits k n` share inputs, then `H(ek)` and the transcript hash (32 bytes each); outputs
`CHTS ‖ SHTS ‖ MS`, byte `i` bit `b` at `8 i + b`. -/
def hsProg (k n : Nat) : Prog := program (shareBits k n + 512) (hsP k n) fun d => d.flatMap fun x => x.toList

theorem hsProg_wf (k n : Nat) : (hsProg k n).Wf = true := PFresh.wf (pfresh_hsP k n) _

/-- The input bits: share bits by `shareWire`, then the bytes of `ekh ++ hh`. -/
def hsInput (k n : Nat) (rs : Nat → Nat → Nat) (ekh hh : List UInt8) (t : Nat) : Bool :=
  if t < shareBits k n then (rs (t / (k + 2) / 256) (t / (k + 2) % 256)).testBit (t % (k + 2))
  else Kdf.bytesInput (ekh ++ hh) (t - shareBits k n)

/-- **The emitted handshake program computes the RFC 8446 handshake secrets of the decoded
ML-KEM message.** Evaluating `hsProg k n` (each call replaying `decode_rounded_n{n+1}_k{k+2}`,
`keccak_f1600` or `sha256_compress`) from the parties' rounded shares `rs p i`, `H(ek)` and the
transcript hash, output `8 i + b` is bit `b` of byte `i` of
`hsSpec (msgOf k n rs) ekh hh = CHTS ‖ SHTS ‖ MS`. -/
theorem handshake_eval (k n : Nat) (rs : Nat → Nat → Nat) (ekh hh : List UInt8) (hekh : ekh.length = 32)
    (hhh : hh.length = 32) :
    ∀ (i : Nat) (_ : i < 96) (b : Nat) (_ : b < 8),
      ((hsProg k n).outputs.getD (8 * i + b) (Lin.const false)).val ((hsProg k n).eval (hsInput k n rs ekh hh)) =
        ((hsSpec (msgOf k n rs) ekh hh).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := (hsProg k n).eval (hsInput k n rs ekh hh)
  have hin : ∀ t, t < shareBits k n + 512 → w t = hsInput k n rs ekh hh t :=
    fun t ht => (hsProg k n).eval_input (hsProg_wf k n) _ t ht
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
    simp only [hsInput, show ¬ 8 * (ekBase k n + j) + c < shareBits k n by omega, ↓reduceIte, Kdf.bytesInput,
      show (8 * (ekBase k n + j) + c - shareBits k n) / 8 = j by omega,
      show (8 * (ekBase k n + j) + c - shareBits k n) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_left hj]
  have hhs := inBytes_den w (ekBase k n + 32) hh fun j hj c hc => by
    rw [hin _ (by omega)]
    simp only [hsInput, show ¬ 8 * (ekBase k n + 32 + j) + c < shareBits k n by omega, ↓reduceIte,
      Kdf.bytesInput, show (8 * (ekBase k n + 32 + j) + c - shareBits k n) / 8 = 32 + j by omega,
      show (8 * (ekBase k n + 32 + j) + c - shareBits k n) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_right (show ekh.length ≤ 32 + j by omega), hekh,
      Nat.add_sub_cancel_left]
  rw [hekh] at hek
  rw [hhh] at hhs
  have h := (hsP_sound k n rs ekh hh hekh).program _ _ w ((hsProg k n).eval_sat (hsProg_wf k n) _) hshares hek hhs
  show ((((hsP k n).run (shareBits k n + 512)).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false)).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  exact h.2 i (by rw [h.1]; simpa [hsSpec, deriveSecret_length, hkdfExtract_length] using hi) b hb

end PqTlsn.Circuit.Handshake
