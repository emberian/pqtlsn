import PqTlsn.Circuit.Handshake
import PqTlsn.Circuit.Arith

/-! # `PqTlsn.Circuit.Hybrid` — the X25519MLKEM768 handshake stage as one program

The hybrid group's shared secret is the ML-KEM key `K = SHA3-512(m ‖ H(ek))[..32]` followed by
the X25519 secret (draft-ietf-tls-ecdhe-mlkem, ML-KEM first for 0x11EC). The parties hold
additive shares `u_p < p` (`p = 2^255 - 19`) of its u-coordinate; the program adds them with the
proved `add_mod_p25519` circuit and runs RFC 8446 §7.1 on `IKM = K ‖ le32(Σ u_p mod p)`.

Inputs: the rounded shares as for `hsProg`, then `H(ek)` and the transcript hash (32 bytes
each), then party `p`'s 255 bits of `u_p` at `uBase k n + 255 p + j`. `hybrid_eval` states the
outputs are `CHTS ‖ SHTS ‖ MS` of that schedule (`scheduleSpec`). -/

namespace PqTlsn.Circuit.Hybrid

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Kdf PqTlsn.Circuit.Handshake
open PqTlsn.Circuit.ModArith (DenV)
open PqTlsn.Circuit.Arith (addModCircuit p25519 binInput addMod_circuit_eval)
open PqTlsn.Spec.Kdf PqTlsn.Spec.Keccak

set_option autoImplicit false

/-- RFC 8446 §7.1 on the shared secret `ikm`: `CHTS ‖ SHTS ‖ master secret`. -/
def scheduleSpec (ikm hh : List UInt8) : List UInt8 :=
  let hs := hkdfExtract earlyDerived ikm
  deriveSecret hs "c hs traffic" hh ++ deriveSecret hs "s hs traffic" hh ++
    hkdfExtract (deriveSecret hs "derived" (sha256 [])) (List.replicate 32 0)
set_option maxRecDepth 8000

/-- The first X25519 input wire. -/
def uBase (k n : Nat) : Nat := shareBits k n + 512

/-- Party `p`'s 255 X25519 input wires from `base`. -/
def uIn (base p : Nat) : List Lin := (List.range 255).map fun j => Lin.wire (base + 255 * p + j)

/-- `u_0 + .. + u_p` modulo `p25519`, one call of `add_mod_p25519` per party after the first. -/
def usumP (base : Nat) : Nat → PB (List Lin)
  | 0 => pure (uIn base 0)
  | p + 1 => do
    let acc ← usumP base p
    callP "add_mod_p25519" (addModCircuit 253 p25519) (acc ++ uIn base (p + 1))

/-- The 32 bytes of a 255-bit value, little-endian (bit 255 zero). -/
def le32 (U : Nat) : List UInt8 := (List.range 32).map fun t => UInt8.ofNat (U / 2 ^ (8 * t))

def ssBytes (acc : List Lin) : List Byte :=
  (List.range 32).map fun t => Vector.ofFn fun b : Fin 8 => acc.getD (8 * t + b.val) (Lin.const false)

def hybridP (k n : Nat) : PB (List Byte) := do
  let ms ← forP (decodeP k n) (List.range 256)
  let m : List Byte := (List.range 32).map fun t => Vector.ofFn fun b : Fin 8 => ms.getD (8 * t + b.val) (Lin.const false)
  let K ← gP (m ++ inBytes (ekBase k n) 32 ++ constBytes ([0x06] ++ List.replicate 6 0 ++ [0x80]))
  let acc ← usumP (uBase k n) n
  let salt ← hmacKeyP (constBytes earlyDerived)
  let hs ← hmacP salt (K ++ ssBytes acc)
  let hk ← hmacKeyP hs
  let chts ← expandLabelP hk "c hs traffic" (inBytes (ekBase k n + 32) 32) 32
  let shts ← expandLabelP hk "s hs traffic" (inBytes (ekBase k n + 32) 32) 32
  let derived ← expandLabelP hk "derived" (constBytes (sha256 [])) 32
  let dk ← hmacKeyP derived
  let master ← hmacP dk (constBytes (List.replicate 32 0))
  pure (chts ++ shts ++ master)

/-- RFC 8446 §7.1 on `K ‖ le32 U`. -/
def hybridSpec (m ekh hh : List UInt8) (U : Nat) : List UInt8 :=
  scheduleSpec ((sha3_512 (m ++ ekh)).take 32 ++ le32 U) hh

/-! ## The X25519 sum -/

/-- The first 255 forms of `l` evaluate to the 255 bits of `U`. -/
def UDen (w : Nat → Bool) (l : List Lin) (U : Nat) : Prop :=
  ∀ j, j < 255 → (l.getD j (Lin.const false)).val w = U.testBit j

theorem uIn_den (base p : Nat) (w : Nat → Bool) (u : Nat)
    (h : ∀ j, j < 255 → w (base + 255 * p + j) = u.testBit j) : UDen w (uIn base p) u := by
  intro j hj
  simp only [uIn, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hj, Option.map_some,
    Option.getD_some, Lin.val_wire]
  exact h j hj

theorem addMod_call (acc ins : List Lin) (X Y : Nat) (w : Nat → Bool) (hX : X < p25519) (hY : Y < p25519)
    (hal : acc.length = 255) (ha : UDen w acc X) (hi : UDen w ins Y) :
    ∀ j, j < 255 → callValue (addModCircuit 253 p25519) (acc ++ ins) w j = ((X + Y) % p25519).testBit j := by
  intro j hj
  rw [callValue, eval_congr (addModCircuit 253 p25519) (y := binInput 255 X Y) fun t ht => ?_]
  · exact addMod_circuit_eval 253 p25519 X Y (by unfold p25519 at hX; omega) (by unfold p25519 at hY; omega)
      (by decide) (by decide) (by omega) j hj
  · have ht' : t < 510 := ht
    simp only [binInput, List.getD_eq_getElem?_getD]
    by_cases h : t < 255
    · rw [List.getElem?_append_left (by rw [hal]; exact h), if_pos h]
      have := ha t h; simpa [List.getD_eq_getElem?_getD] using this
    · rw [List.getElem?_append_right (by rw [hal]; omega), if_neg h, hal]
      have := hi (t - 255) (by omega); simpa [List.getD_eq_getElem?_getD] using this

theorem PSound.and {α : Type} {m : PB α} {P Q : (Nat → Bool) → α → Prop} (hP : PSound m P) (hQ : PSound m Q) :
    PSound m fun w a => P w a ∧ Q w a := fun n w h => ⟨hP n w h, hQ n w h⟩

theorem addModCircuit_outputs : (addModCircuit 253 p25519).outputs.length = 255 := by
  simp [addModCircuit, Arith.binCircuit, Circuit.norm, circuit]

theorem callP_length (name : String) (C : Circuit) (ins : List Lin) :
    PSound (callP name C ins) fun _ outs => outs.length = C.outputs.length := fun n w _ => by simp [callP]

theorem usumP_sound (base n : Nat) (us : Nat → Nat) (hus : ∀ p, p ≤ n → us p < p25519) :
    ∀ p, p ≤ n → PSound (usumP base p) fun w acc => acc.length = 255 ∧
      ((∀ q, q ≤ n → ∀ j, j < 255 → w (base + 255 * q + j) = (us q).testBit j) →
        UDen w acc ((Decode.psum us (p + 1)) % p25519))
  | 0, _ => PSound.pure _ fun w => ⟨by simp [uIn], fun h => by
      have := uIn_den base 0 w (us 0) (h 0 (Nat.zero_le _))
      simpa [Decode.psum, Nat.mod_eq_of_lt (hus 0 (Nat.zero_le _))] using this⟩
  | p + 1, hp => by
    refine PSound.bind (usumP_sound base n us hus p (by omega)) fun acc =>
      (PSound.and (PSound.call _ _ _) (callP_length _ _ _)).mono ?_
    intro w outs ⟨hout, hlen⟩ ⟨hal, hacc⟩
    refine ⟨by rw [hlen, addModCircuit_outputs], fun h j hj => ?_⟩
    have ha := hacc h
    have hi := uIn_den base (p + 1) w (us (p + 1)) (h (p + 1) hp)
    have hX : Decode.psum us (p + 1) % p25519 < p25519 := Nat.mod_lt _ (by decide)
    rw [hout j, addMod_call acc _ _ _ w hX (hus _ hp) hal ha hi j hj]
    congr 1
    show (Decode.psum us (p + 1) % p25519 + us (p + 1)) % p25519 = (Decode.psum us (p + 1) + us (p + 1)) % p25519
    rw [Nat.add_mod, Nat.mod_mod, ← Nat.add_mod]

/-! ## The stage -/

theorem ssBytes_den (w : Nat → Bool) (acc : List Lin) (U : Nat) (hal : acc.length = 255) (hU : U < 2 ^ 255)
    (h : UDen w acc U) : BsDen w (ssBytes acc) (le32 U) := by
  refine ⟨by simp [ssBytes, le32], fun t ht => ?_⟩
  have ht' : t < 32 := by simpa [ssBytes] using ht
  intro b hb
  simp only [ssBytes, le32, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range ht', Option.map_some,
    Option.getD_some, Vector.getElem_ofFn]
  rw [u8bit _ _ hb, Nat.testBit_div_two_pow, Nat.add_comm b]
  by_cases hj : 8 * t + b < 255
  · have := h (8 * t + b) hj; simpa [List.getD_eq_getElem?_getD] using this
  · rw [List.getElem?_eq_none (by rw [hal]; omega), Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hU
      (Nat.pow_le_pow_right (by decide) (by omega)))]
    rfl

theorem le32_length (U : Nat) : (le32 U).length = 32 := by simp [le32]

theorem hybridP_sound (k n : Nat) (rs : Nat → Nat → Nat) (us : Nat → Nat) (hus : ∀ p, p ≤ n → us p < p25519)
    (ekh hh : List UInt8) (hekh : ekh.length = 32) :
    PSound (hybridP k n) fun w d =>
      (∀ p, p ≤ n → ∀ i, i < 256 → ∀ j, j < k + 2 → w (shareWire k p i j) = (rs p i).testBit j) →
      (∀ q, q ≤ n → ∀ j, j < 255 → w (uBase k n + 255 * q + j) = (us q).testBit j) →
      BsDen w (inBytes (ekBase k n) 32) ekh → BsDen w (inBytes (ekBase k n + 32) 32) hh →
      BsDen w d (hybridSpec (msgOf k n rs) ekh hh (Decode.psum us (n + 1) % p25519)) := by
  unfold hybridP
  have hmsg : (msgOf k n rs ++ ekh).length ≤ 70 := by simp [msgOf, hekh]
  let U := Decode.psum us (n + 1) % p25519
  let K := (sha3_512 (msgOf k n rs ++ ekh)).take 32
  let HS := hkdfExtract earlyDerived (K ++ le32 U)
  let D := deriveSecret HS "derived" (sha256 [])
  refine PSound.bind (PSound.forP _ (fun i w o => (∀ p, p ≤ n → ∀ j, j < k + 2 →
    w (shareWire k p i j) = (rs p i).testBit j) → o.val w = mbit k n rs i) (decodeP_sound k n · rs) _) fun ms => ?_
  refine PSound.bind (gP_sound _ (msgOf k n rs ++ ekh) hmsg) fun Kf => ?_
  refine PSound.bind (usumP_sound (uBase k n) n us hus n (Nat.le_refl _)) fun acc => ?_
  refine PSound.bind (hmacKeyP_sound _ earlyDerived) fun salt => ?_
  refine PSound.bind (hmacP_sound salt (Kf ++ ssBytes acc) earlyDerived (K ++ le32 U) (by rw [earlyDerived_length]; omega))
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
  have kD := hderived kHK (BsDen.const w (sha256 []))
  exact ((hchts kHK hhw).append (hshts kHK hhw)).append (hmaster (hdk kD) (BsDen.const w _))

theorem pfresh_usumP (base n : Nat) : ∀ p, p ≤ n → PFresh (usumP base p) (base + 255 * (n + 1))
    fun m acc => ∀ l ∈ acc, l.below m = true
  | 0, _ => PFresh.pure _ fun m hm l hl => by
      simp only [uIn, List.mem_map, List.mem_range] at hl
      obtain ⟨j, hj, rfl⟩ := hl
      simp [Lin.below, Lin.wire]; omega
  | p + 1, hp => by
    refine PFresh.bind (pfresh_usumP base n p (by omega)) fun acc m hm hacc => PFresh.call _ _ fun l hl => ?_
    rcases List.mem_append.mp hl with hl | hl
    · exact hacc l hl
    · simp only [uIn, List.mem_map, List.mem_range] at hl
      obtain ⟨j, hj, rfl⟩ := hl
      simp [Lin.below, Lin.wire]
      have : 255 * (p + 1) + 255 ≤ 255 * (n + 1) := by omega
      omega

/-- Number of inputs: shares, `H(ek)`, the transcript hash, the X25519 shares. -/
def hybridInputs (k n : Nat) : Nat := uBase k n + 255 * (n + 1)

theorem pfresh_hybridP (k n : Nat) : PFresh (hybridP k n) (hybridInputs k n) fun m d => BytesBelow m d := by
  unfold hybridP hybridInputs
  have h8 : 8 * ekBase k n = shareBits k n := by unfold ekBase shareBits; rw [← Nat.mul_assoc, ← Nat.mul_assoc]
  refine PFresh.bind (pfresh_forP _ (fun m o => o.below m = true) (fun _ _ _ h hb => Lin.below_mono hb h) _
    fun i hi => (pfresh_decodeP k n i (List.mem_range.mp hi)).weaken (by unfold uBase; omega)) fun ms n1 h1 hms => ?_
  have hm : BytesBelow n1 ((List.range 32).map fun t => Vector.ofFn fun b : Fin 8 =>
      ms.getD (8 * t + b.val) (Lin.const false)) := fun x hx c hc => by
    simp only [List.mem_map, List.mem_range] at hx
    obtain ⟨t, _, rfl⟩ := hx
    simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
    cases hg : ms[8 * t + c]? with
    | none => rfl
    | some y => exact hms y (List.mem_of_getElem? hg)
  have hek := inBytes_below (ekBase k n) 32 n1 (by unfold uBase at h1; omega)
  have hhh := inBytes_below (ekBase k n + 32) 32 n1 (by unfold uBase at h1; omega)
  refine PFresh.bind (pfresh_gP ((hm.append hek).append (BytesBelow.const _ _))) fun K n2 h2 hK => ?_
  refine PFresh.bind ((pfresh_usumP (uBase k n) n n (Nat.le_refl _)).weaken (show uBase k n + 255 * (n + 1) ≤ n2 by omega))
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

def hybridProg (k n : Nat) : Prog := program (hybridInputs k n) (hybridP k n) fun d => d.flatMap fun x => x.toList

theorem hybridProg_wf (k n : Nat) : (hybridProg k n).Wf = true := PFresh.wf (pfresh_hybridP k n) _

/-- The input bits: shares, `H(ek) ‖ hh`, then the X25519 shares, 255 bits each. -/
def hybridInput (k n : Nat) (rs : Nat → Nat → Nat) (ekh hh : List UInt8) (us : Nat → Nat) (t : Nat) : Bool :=
  if t < uBase k n then hsInput k n rs ekh hh t else (us ((t - uBase k n) / 255)).testBit ((t - uBase k n) % 255)

/-- **The emitted hybrid handshake program.** Evaluating `hybridProg k n` from the parties'
rounded ML-KEM shares `rs p i`, `H(ek)`, the transcript hash `hh` and the parties' X25519 shares
`us p < 2^255 - 19`, output `8 i + b` is bit `b` of byte `i` of `CHTS ‖ SHTS ‖ MS` (RFC 8446 §7.1)
for the shared secret `K ‖ le32((Σ us p) mod (2^255 - 19))`, `K = SHA3-512(m ‖ H(ek))[..32]`. -/
theorem hybrid_eval (k n : Nat) (rs : Nat → Nat → Nat) (us : Nat → Nat) (hus : ∀ p, p ≤ n → us p < p25519)
    (ekh hh : List UInt8) (hekh : ekh.length = 32) (hhh : hh.length = 32) :
    ∀ (i : Nat) (_ : i < 96) (b : Nat) (_ : b < 8),
      ((hybridProg k n).outputs.getD (8 * i + b) (Lin.const false)).val
          ((hybridProg k n).eval (hybridInput k n rs ekh hh us)) =
        ((hybridSpec (msgOf k n rs) ekh hh (Decode.psum us (n + 1) % p25519)).getD i 0).toBitVec.getLsbD b := by
  intro i hi b hb
  let w := (hybridProg k n).eval (hybridInput k n rs ekh hh us)
  have hin : ∀ t, t < hybridInputs k n → w t = hybridInput k n rs ekh hh us t :=
    fun t ht => (hybridProg k n).eval_input (hybridProg_wf k n) _ t ht
  have h8 : 8 * ekBase k n = shareBits k n := by unfold ekBase shareBits; rw [← Nat.mul_assoc, ← Nat.mul_assoc]
  have hsw : ∀ t, t < uBase k n → w t = hsInput k n rs ekh hh t := fun t ht => by
    rw [hin t (by unfold hybridInputs; omega)]; simp [hybridInput, ht]
  have hshares : ∀ p, p ≤ n → ∀ i, i < 256 → ∀ j, j < k + 2 → w (shareWire k p i j) = (rs p i).testBit j :=
    fun p hp i' hi' j hj => by
      have hlt := shareWire_lt k n p i' j hp hi' hj
      rw [hsw _ (by unfold uBase; omega)]
      simp only [hsInput]
      rw [if_pos hlt]
      simp only [shareWire]
      have e1 : ((256 * p + i') * (k + 2) + j) / (k + 2) = 256 * p + i' := by
        rw [Nat.add_comm, Nat.add_mul_div_right _ _ (by omega), Nat.div_eq_of_lt hj, Nat.zero_add]
      have e2 : ((256 * p + i') * (k + 2) + j) % (k + 2) = j := by
        rw [Nat.add_comm, Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt hj]
      rw [e1, e2, show (256 * p + i') / 256 = p by omega, show (256 * p + i') % 256 = i' by omega]
  have hek := inBytes_den w (ekBase k n) ekh fun j hj c hc => by
    rw [hsw _ (by unfold uBase; omega)]
    simp only [hsInput, show ¬ 8 * (ekBase k n + j) + c < shareBits k n by omega, ↓reduceIte, Kdf.bytesInput,
      show (8 * (ekBase k n + j) + c - shareBits k n) / 8 = j by omega,
      show (8 * (ekBase k n + j) + c - shareBits k n) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_left hj]
  have hhs := inBytes_den w (ekBase k n + 32) hh fun j hj c hc => by
    rw [hsw _ (by unfold uBase; omega)]
    simp only [hsInput, show ¬ 8 * (ekBase k n + 32 + j) + c < shareBits k n by omega, ↓reduceIte,
      Kdf.bytesInput, show (8 * (ekBase k n + 32 + j) + c - shareBits k n) / 8 = 32 + j by omega,
      show (8 * (ekBase k n + 32 + j) + c - shareBits k n) % 8 = c by omega,
      List.getD_eq_getElem?_getD, List.getElem?_append_right (show ekh.length ≤ 32 + j by omega), hekh,
      Nat.add_sub_cancel_left]
  have hu : ∀ q, q ≤ n → ∀ j, j < 255 → w (uBase k n + 255 * q + j) = (us q).testBit j := fun q hq j hj => by
    rw [hin _ (by unfold hybridInputs; have : 255 * q + j < 255 * (n + 1) := by omega
                  omega)]
    simp only [hybridInput, show ¬ uBase k n + 255 * q + j < uBase k n by omega, ↓reduceIte,
      show (uBase k n + 255 * q + j - uBase k n) / 255 = q by omega,
      show (uBase k n + 255 * q + j - uBase k n) % 255 = j by omega]
  rw [hekh] at hek
  rw [hhh] at hhs
  have h := (hybridP_sound k n rs us hus ekh hh hekh).program _ _ w ((hybridProg k n).eval_sat (hybridProg_wf k n) _)
    hshares hu hek hhs
  show ((((hybridP k n).run (hybridInputs k n)).val.flatMap fun x => x.toList).getD (8 * i + b) (Lin.const false)).val w = _
  rw [flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) i b hb]
  exact h.2 i (by rw [h.1]; simpa [hybridSpec, scheduleSpec, deriveSecret_length, hkdfExtract_length] using hi) b hb

end PqTlsn.Circuit.Hybrid
