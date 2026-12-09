import PqTlsn.Circuit.AppStage

/-! # `PqTlsn.Circuit.KeySchedule` — the TLS 1.3 key schedule with opened inner states

HMAC-SHA256 under a key `k` is `sha256(kpad k ⊕ opad ‖ sha256(kpad k ⊕ ipad ‖ m))`. With the
keyed chaining values `IV1(k) = f(H0, kpad k ⊕ ipad)` and `IV2(k) = f(H0, kpad k ⊕ opad)`
(`ivIn`, `ivOut`), the inner hash `inner k m = sha256(kpad k ⊕ ipad ‖ m)` can be computed by
whoever holds `IV1(k)`, and the circuit only finishes the outer hash from `IV2(k)`. These
programs are the key schedule split that way (one program per stage of the session); each
theorem says what the program outputs on the bits of the stated inputs:

* `h2Prog`: from `IV2(HS)` and the inner digests of `HS` for `c hs traffic`, `s hs traffic`
  (transcript hash `hh`) and `derived` (`sha256 []`): `CHTS ‖ SHTS ‖ IV1(D) ‖ IV2(D)`.
* `msProg`: from `IV2(D)` and `inner D 0^32`: `IV1(MS) ‖ IV2(MS)`, `MS = HKDF-Extract(D, 0^32)`.
* `a1Prog`: from `IV2(MS)` and the inner digests for `c ap traffic`, `s ap traffic` (`hh`):
  `CATS ‖ SATS ‖ IV1(CATS) ‖ IV2(CATS) ‖ Keccak-256("pqtlsn/sats" ‖ SATS)`.
* `a2Prog`: from `IV2(CATS)` and the inner digests for `key`, `iv`: `key ‖ iv`.

Whether opening `IV1` is sound is a property of the protocol, not of these circuits; it is
argued where the stages are built (`pqtlsn-mpc`). -/

namespace PqTlsn.Circuit.KeySchedule

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Kdf PqTlsn.Circuit.Handshake
open PqTlsn.Circuit.AppStage PqTlsn.Circuit.Sha256 PqTlsn.Spec.Kdf PqTlsn.Spec.Keccak PqTlsn.Spec.Sha256

set_option autoImplicit false

/-! ## Specifications of the split -/

/-- `IV1(k)`: the chaining value after the inner pad block. -/
def ivIn (key : List UInt8) : Vector UInt32 8 := sha256Compress shaH0 (blockOf ((kpad key).map (· ^^^ 0x36)) 0)
/-- `IV2(k)`: the chaining value after the outer pad block. -/
def ivOut (key : List UInt8) : Vector UInt32 8 := sha256Compress shaH0 (blockOf ((kpad key).map (· ^^^ 0x5c)) 0)
/-- The inner hash of HMAC. -/
def inner (key m : List UInt8) : List UInt8 := sha256 ((kpad key).map (· ^^^ 0x36) ++ m)
/-- The info of `HKDF-Expand-Label(·, label, ctx, len)`'s single block. -/
def labelInfo (len : Nat) (label : String) (ctx : List UInt8) : List UInt8 := hkdfLabel len label.toUTF8.toList ctx ++ [1]

/-! ## Bits -/

def bytesBits (bs : List UInt8) : List Bool := (List.range (8 * bs.length)).map fun t => (bs.getD (t / 8) 0).toBitVec.getLsbD (t % 8)
def stateBits (H : Vector UInt32 8) : List Bool := (List.range 256).map fun t => (H.toList.getD (t / 32) 0).toBitVec.getLsbD (t % 32)

/-- The forms `l` evaluate to `bs`. -/
def BitsDen (w : Nat → Bool) (l : List Lin) (bs : List Bool) : Prop :=
  l.length = bs.length ∧ ∀ t, t < l.length → (l.getD t (Lin.const false)).val w = bs.getD t false

theorem BitsDen.append {w : Nat → Bool} {l m : List Lin} {a b : List Bool} (h₁ : BitsDen w l a) (h₂ : BitsDen w m b) :
    BitsDen w (l ++ m) (a ++ b) := by
  refine ⟨by simp [h₁.1, h₂.1], fun t ht => ?_⟩
  simp only [List.getD_eq_getElem?_getD] at *
  by_cases h : t < l.length
  · rw [List.getElem?_append_left h, List.getElem?_append_left (h₁.1 ▸ h)]
    simpa [List.getD_eq_getElem?_getD] using h₁.2 t h
  · rw [List.getElem?_append_right (by omega), List.getElem?_append_right (by rw [← h₁.1]; omega), ← h₁.1]
    have := h₂.2 (t - l.length) (by simp at ht; omega)
    simpa [List.getD_eq_getElem?_getD] using this

def bytesLins (d : List Byte) : List Lin := d.flatMap fun x => x.toList
def stateLins (h : Vector Word 8) : List Lin := h.toList.flatMap fun x => x.toList

theorem flatMap_length_vec {n : Nat} (l : List (Vector Lin n)) : (l.flatMap fun x => x.toList).length = n * l.length := by
  induction l with
  | nil => simp
  | cons x l ih => simp [List.flatMap_cons, ih, Nat.mul_succ]; omega

theorem BitsDen.bytes {w : Nat → Bool} {d : List Byte} {bs : List UInt8} (h : BsDen w d bs) :
    BitsDen w (bytesLins d) (bytesBits bs) := by
  refine ⟨by rw [bytesLins, flatMap_length_vec, h.1]; simp [bytesBits], fun t ht => ?_⟩
  simp only [bytesLins, flatMap_length_vec] at ht
  have e : t = 8 * (t / 8) + t % 8 := (Nat.div_add_mod t 8).symm
  have hi : t / 8 < d.length := by omega
  simp only [bytesLins]
  rw [e, flatMap_getD_vec _ zeroB (fun j hj => by simp [zeroB]) _ _ (Nat.mod_lt _ (by decide)), ← e]
  rw [h.2 (t / 8) hi (t % 8) (Nat.mod_lt _ (by decide))]
  simp [bytesBits, List.getD_eq_getElem?_getD, show t < 8 * bs.length by rw [← h.1]; omega]

theorem BitsDen.state {w : Nat → Bool} {s : Vector Word 8} {H : Vector UInt32 8} (h : Denotes8 w s H) :
    BitsDen w (stateLins s) (stateBits H) := by
  refine ⟨by rw [stateLins, flatMap_length_vec]; simp [stateBits], fun t ht => ?_⟩
  simp only [stateLins, flatMap_length_vec, Vector.length_toList] at ht
  have e : t = 32 * (t / 32) + t % 32 := (Nat.div_add_mod t 32).symm
  have hi : t / 32 < 8 := by omega
  simp only [stateLins]
  rw [e, flatMap_getD_vec _ (Vector.replicate 32 (Lin.const false)) (fun j hj => by simp) _ _ (Nat.mod_lt _ (by decide)), ← e]
  have hs : s.toList.getD (t / 32) (Vector.replicate 32 (Lin.const false)) = s[t / 32] := by
    simp [List.getD_eq_getElem?_getD, hi]
  have hH : H.toList.getD (t / 32) 0 = H[t / 32] := by simp [List.getD_eq_getElem?_getD, hi]
  rw [hs, h (t / 32) hi (t % 32) (Nat.mod_lt _ (by decide))]
  simp only [stateBits, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range (show t < 256 by omega),
    Option.map_some, Option.getD_some]
  rw [← List.getD_eq_getElem?_getD, hH]

/-! ## Inputs -/

/-- A chaining value input from wire `base`: word `i` bit `j` at `base + 32 i + j`. -/
def inState (base : Nat) : Vector Word 8 := Vector.ofFn fun i => Vector.ofFn fun j => Lin.wire (base + 32 * i.val + j.val)

theorem inState_den (w : Nat → Bool) (base : Nat) (H : Vector UInt32 8)
    (hw : ∀ t, t < 256 → w (base + t) = (stateBits H).getD t false) : Denotes8 w (inState base) H := by
  intro i hi j hj
  simp only [inState, Vector.getElem_ofFn, Lin.val_wire]
  rw [show base + 32 * i + j = base + (32 * i + j) by omega, hw _ (by omega)]
  simp only [stateBits, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range (show 32 * i + j < 256 by omega),
    Option.map_some, Option.getD_some]
  rw [show (32 * i + j) / 32 = i by omega, show (32 * i + j) % 32 = j by omega]
  simp [hi]

theorem inBytes_bits (w : Nat → Bool) (base : Nat) (bs : List UInt8)
    (hw : ∀ t, t < 8 * bs.length → w (8 * base + t) = (bytesBits bs).getD t false) :
    BsDen w (inBytes base bs.length) bs :=
  inBytes_den w base bs fun i hi b hb => by
    rw [show 8 * (base + i) + b = 8 * base + (8 * i + b) by omega, hw _ (by omega)]
    simp only [bytesBits, List.getD_eq_getElem?_getD, List.getElem?_map,
      List.getElem?_range (show 8 * i + b < 8 * bs.length by omega), Option.map_some, Option.getD_some]
    rw [show (8 * i + b) / 8 = i by omega, show (8 * i + b) % 8 = b by omega]

theorem bytesBits_length (bs : List UInt8) : (bytesBits bs).length = 8 * bs.length := by simp [bytesBits]
theorem stateBits_length (H : Vector UInt32 8) : (stateBits H).length = 256 := by simp [stateBits]

/-- The input function of a bit list. -/
def listInput (bits : List Bool) (t : Nat) : Bool := bits.getD t false

/-- **Evaluation of a program built from an action.** If the action's outputs evaluate to `spec`
whenever the input wires hold `bits`, so do the emitted program's on `listInput bits`. -/
theorem program_eval {α : Type} (act : PB α) (outs : α → List Lin) (bits spec : List Bool) {V : Nat → α → Prop}
    (hfresh : PFresh act bits.length V)
    (hsound : PSound act fun w a => (∀ t, t < bits.length → w t = bits.getD t false) → BitsDen w (outs a) spec) :
    ∀ t, t < spec.length →
      ((program bits.length act outs).outputs.getD t (Lin.const false)).val
        ((program bits.length act outs).eval (listInput bits)) = spec.getD t false := by
  intro t ht
  have hwf := PFresh.wf hfresh outs
  have h := hsound.program bits.length outs _ ((program bits.length act outs).eval_sat hwf _)
    (fun s hs => by rw [Prog.eval_input _ hwf _ s hs])
  show ((outs (act.run bits.length).val).getD t (Lin.const false)).val _ = _
  exact h.2 t (by rw [h.1]; exact ht)

/-- Wires `off .. off + seg.length - 1` of `pre ++ seg ++ post`, `off = pre.length`. -/
theorem getD_mid (pre seg post : List Bool) (t : Nat) (ht : t < seg.length) :
    (pre ++ seg ++ post).getD (pre.length + t) false = seg.getD t false := by
  simp only [List.getD_eq_getElem?_getD, List.append_assoc, List.getElem?_append_right (Nat.le_add_right _ _),
    Nat.add_sub_cancel_left, List.getElem?_append_left ht]

/-! ## The outer step -/

theorem kpad_xor_length (key : List UInt8) (c : UInt8) (h : key.length ≤ 64) : ((kpad key).map (· ^^^ c)).length = 64 := by
  simp [kpad_length key h]

/-- From `IV2(k)` and `inner k m`, `finishP` computes `HMAC(k, m)`. -/
theorem outer_sound (s : Vector Word 8) (d : List Byte) (key m : List UInt8) (hk : key.length ≤ 64) :
    PSound (finishP s d) fun w o => Denotes8 w s (ivOut key) → BsDen w d (inner key m) → BsDen w o (hmac key m) :=
  (finishP_sound s d _ (inner key m) (kpad_xor_length key 0x5c hk)).mono fun w o h hs hd => by
    have := h hs hd; simpa [hmac, kpad, inner] using this

theorem hmac_length (key m : List UInt8) : (hmac key m).length = 32 := by simp [hmac, sha256_length]

theorem take_hmac (key m : List UInt8) : (hmac key m).take 32 = hmac key m := List.take_of_length_le (by simp [hmac_length])

/-- `HKeyDen` in terms of `ivIn` and `ivOut`. -/
theorem hkeyDen_iff (w : Nat → Bool) (k : HKey) (key : List UInt8) :
    HKeyDen w k key ↔ Denotes8 w k.inner (ivIn key) ∧ Denotes8 w k.outer (ivOut key) := Iff.rfl

def keyLins (k : HKey) : List Lin := stateLins k.inner ++ stateLins k.outer
def keyBits (key : List UInt8) : List Bool := stateBits (ivIn key) ++ stateBits (ivOut key)

theorem BitsDen.key {w : Nat → Bool} {k : HKey} {key : List UInt8} (h : HKeyDen w k key) :
    BitsDen w (keyLins k) (keyBits key) := (BitsDen.state h.1).append (BitsDen.state h.2)

theorem StateBelow.lins {k : Nat} {s : Vector Word 8} (h : StateBelow k s) : ∀ l ∈ stateLins s, l.below k = true := by
  intro l hl
  simp only [stateLins, List.mem_flatMap] at hl
  obtain ⟨x, hx, hl⟩ := hl
  obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp hx
  obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp hl
  simp only [Vector.getElem_toList]
  exact h i (by simpa using hi) j (by simpa using hj)

theorem BytesBelow.lins {k : Nat} {d : List Byte} (h : BytesBelow k d) : ∀ l ∈ bytesLins d, l.below k = true := by
  intro l hl
  simp only [bytesLins, List.mem_flatMap] at hl
  obtain ⟨x, hx, hl⟩ := hl
  obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp hl
  simp only [Vector.getElem_toList]
  exact h x hx j (by simpa using hj)

theorem inState_below (base k : Nat) (h : base + 256 ≤ k) : StateBelow k (inState base) := fun i hi j hj => by
  simp only [inState, Vector.getElem_ofFn, Lin.below, Lin.wire, List.all_cons, List.all_nil, Bool.and_true,
    decide_eq_true_eq]; omega

/-! ## H2: the handshake traffic secrets and the `derived` key -/

def h2P : PB (List Lin) := do
  let s := inState 0
  let chts ← finishP s (inBytes 32 32)
  let shts ← finishP s (inBytes 64 32)
  let d ← finishP s (inBytes 96 32)
  let dk ← hmacKeyP d
  pure (bytesLins chts ++ bytesLins shts ++ keyLins dk)

def h2Input (HS hh : List UInt8) : List Bool :=
  stateBits (ivOut HS) ++ bytesBits (inner HS (labelInfo 32 "c hs traffic" hh)) ++
    bytesBits (inner HS (labelInfo 32 "s hs traffic" hh)) ++ bytesBits (inner HS (labelInfo 32 "derived" (sha256 [])))

def h2Spec (HS hh : List UInt8) : List Bool :=
  bytesBits (deriveSecret HS "c hs traffic" hh) ++ bytesBits (deriveSecret HS "s hs traffic" hh) ++
    keyBits (deriveSecret HS "derived" (sha256 []))

theorem deriveSecret_hmac (s : List UInt8) (l : String) (h : List UInt8) :
    deriveSecret s l h = hmac s (labelInfo 32 l h) := by
  simp [deriveSecret, expandLabel, hkdfExpand1, labelInfo, take_hmac]

theorem inner_length (k m : List UInt8) : (inner k m).length = 32 := sha256_length _

theorem h2Input_length (HS hh : List UInt8) : (h2Input HS hh).length = 1024 := by
  simp [h2Input, stateBits_length, bytesBits_length, inner_length]

theorem h2P_sound (HS hh : List UInt8) (hHS : HS.length = 32) :
    PSound h2P fun w o => (∀ t, t < 1024 → w t = (h2Input HS hh).getD t false) → BitsDen w o (h2Spec HS hh) := by
  unfold h2P
  have hk : HS.length ≤ 64 := by omega
  refine PSound.bind (outer_sound _ _ HS (labelInfo 32 "c hs traffic" hh) hk) fun chts => ?_
  refine PSound.bind (outer_sound _ _ HS (labelInfo 32 "s hs traffic" hh) hk) fun shts => ?_
  refine PSound.bind (outer_sound _ _ HS (labelInfo 32 "derived" (sha256 [])) hk) fun d => ?_
  refine PSound.bind (hmacKeyP_sound d (deriveSecret HS "derived" (sha256 []))) fun dk => PSound.pure _ ?_
  intro w hdk hd hshts hchts hw
  have hs : Denotes8 w (inState 0) (ivOut HS) := inState_den w 0 _ fun t ht => by
    rw [Nat.zero_add, hw t (by omega)]
    simp only [h2Input, List.append_assoc]
    rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_append_left (by rw [stateBits_length]; exact ht)]
  have seg : ∀ (off : Nat) (pre post : List Bool) (bs : List UInt8), pre.length = 8 * off →
      h2Input HS hh = pre ++ bytesBits bs ++ post → BsDen w (inBytes off bs.length) bs := by
    intro off pre post bs hpre he
    refine inBytes_bits w off bs fun t ht => ?_
    rw [hw _ (by rw [← h2Input_length HS hh, he]; simp [bytesBits_length]; omega), he, ← hpre]
    exact getD_mid pre _ post t (by rw [bytesBits_length]; exact ht)
  let IC := inner HS (labelInfo 32 "c hs traffic" hh)
  let IS := inner HS (labelInfo 32 "s hs traffic" hh)
  let ID := inner HS (labelInfo 32 "derived" (sha256 []))
  have hc := seg 32 (stateBits (ivOut HS)) (bytesBits IS ++ bytesBits ID) IC (by rw [stateBits_length])
    (by simp only [h2Input, List.append_assoc, IC, IS, ID])
  have hsx := seg 64 (stateBits (ivOut HS) ++ bytesBits IC) (bytesBits ID) IS
    (by simp [stateBits_length, bytesBits_length, inner_length, IC])
    (by simp only [h2Input, List.append_assoc, IC, IS, ID])
  have hdx := seg 96 (stateBits (ivOut HS) ++ bytesBits IC ++ bytesBits IS) [] ID
    (by simp [stateBits_length, bytesBits_length, inner_length, IC, IS])
    (by simp only [h2Input, List.append_nil, IC, IS, ID])
  rw [inner_length] at hc hsx hdx
  have kc := hchts hs hc
  have ks := hshts hs hsx
  have kd := hd hs hdx
  rw [← deriveSecret_hmac] at kc ks kd
  exact ((BitsDen.bytes kc).append (BitsDen.bytes ks)).append (BitsDen.key (hdk kd))

theorem pfresh_h2P : PFresh h2P 1024 fun n o => ∀ l ∈ o, l.below n = true := by
  unfold h2P
  have hs := inState_below 0 1024 (by decide)
  refine PFresh.bind (pfresh_finishP hs (inBytes_below 32 32 1024 (by decide))) fun c n1 h1 hc => ?_
  refine PFresh.bind (pfresh_finishP (hs.mono h1) (inBytes_below 64 32 n1 (by omega))) fun s n2 h2 hsh => ?_
  refine PFresh.bind (pfresh_finishP ((hs.mono h1).mono h2) (inBytes_below 96 32 n2 (by omega))) fun d n3 h3 hd => ?_
  refine PFresh.bind (pfresh_hmacKeyP hd) fun dk n4 h4 hdk => PFresh.pure _ fun n5 h5 l hl => ?_
  simp only [keyLins, List.mem_append] at hl
  rcases hl with (hl | hl) | hl | hl
  · exact Lin.below_mono (BytesBelow.lins hc l hl) (by omega)
  · exact Lin.below_mono (BytesBelow.lins hsh l hl) (by omega)
  · exact Lin.below_mono (StateBelow.lins hdk.1 l hl) h5
  · exact Lin.below_mono (StateBelow.lins hdk.2 l hl) h5

def h2Prog : Prog := program 1024 h2P id

/-- **H2.** On `IV2(HS)` and the three inner digests of the handshake secret `HS` (transcript
hash `hh`), the emitted program outputs `CHTS ‖ SHTS ‖ IV1(D) ‖ IV2(D)` (RFC 8446 §7.1), with
`D = Derive-Secret(HS, "derived", "")`. -/
theorem h2_eval (HS hh : List UInt8) (hHS : HS.length = 32) :
    ∀ t, t < (h2Spec HS hh).length →
      (h2Prog.outputs.getD t (Lin.const false)).val (h2Prog.eval (listInput (h2Input HS hh))) = (h2Spec HS hh).getD t false := by
  have := program_eval h2P id (h2Input HS hh) (h2Spec HS hh) (by rw [h2Input_length]; exact pfresh_h2P)
    ((h2P_sound HS hh hHS).mono fun w o h hw => h fun t ht => hw t (by rw [h2Input_length]; exact ht))
  rwa [h2Input_length] at this

/-! ## Input slices -/

theorem seg_bytes (w : Nat → Bool) (bits : List Bool) (hw : ∀ t, t < bits.length → w t = bits.getD t false)
    (off : Nat) (pre post : List Bool) (bs : List UInt8) (hpre : pre.length = 8 * off)
    (he : bits = pre ++ bytesBits bs ++ post) : BsDen w (inBytes off bs.length) bs := by
  refine inBytes_bits w off bs fun t ht => ?_
  rw [hw _ (by rw [he]; simp [bytesBits_length]; omega), he, ← hpre]
  exact getD_mid pre _ post t (by rw [bytesBits_length]; exact ht)

theorem seg_state (w : Nat → Bool) (bits : List Bool) (hw : ∀ t, t < bits.length → w t = bits.getD t false)
    (H : Vector UInt32 8) (post : List Bool) (he : bits = stateBits H ++ post) : Denotes8 w (inState 0) H :=
  inState_den w 0 H fun t ht => by
    rw [Nat.zero_add, hw t (by rw [he]; simp [stateBits_length]; omega), he, List.getD_eq_getElem?_getD,
      List.getD_eq_getElem?_getD, List.getElem?_append_left (by rw [stateBits_length]; exact ht)]

theorem inner_bits (k m : List UInt8) : (bytesBits (inner k m)).length = 256 := by
  rw [bytesBits_length, inner_length]

/-! ## Open: the master secret -/

def msP : PB (List Lin) := do
  let ms ← finishP (inState 0) (inBytes 32 32)
  let mk ← hmacKeyP ms
  pure (keyLins mk)

def msInput (D : List UInt8) : List Bool := stateBits (ivOut D) ++ bytesBits (inner D (List.replicate 32 0))
def msSpec (D : List UInt8) : List Bool := keyBits (hkdfExtract D (List.replicate 32 0))

theorem msInput_length (D : List UInt8) : (msInput D).length = 512 := by simp [msInput, stateBits_length, inner_bits]

theorem msP_sound (D : List UInt8) (hD : D.length = 32) :
    PSound msP fun w o => (∀ t, t < (msInput D).length → w t = (msInput D).getD t false) → BitsDen w o (msSpec D) := by
  unfold msP
  refine PSound.bind (outer_sound _ _ D (List.replicate 32 0) (by omega)) fun ms => ?_
  refine PSound.bind (hmacKeyP_sound ms (hkdfExtract D (List.replicate 32 0))) fun mk => PSound.pure _ ?_
  intro w hmk hms hw
  have hs := seg_state w _ hw (ivOut D) _ rfl
  have hi := seg_bytes w _ hw 32 (stateBits (ivOut D)) [] (inner D (List.replicate 32 0)) (by rw [stateBits_length])
    (by simp [msInput])
  rw [inner_length] at hi
  exact BitsDen.key (hmk (hms hs hi))

theorem pfresh_msP : PFresh msP 512 fun n o => ∀ l ∈ o, l.below n = true := by
  unfold msP
  refine PFresh.bind (pfresh_finishP (inState_below 0 512 (by decide)) (inBytes_below 32 32 512 (by decide)))
    fun ms n1 h1 hms => PFresh.bind (pfresh_hmacKeyP hms) fun mk n2 h2 hmk => PFresh.pure _ fun n3 h3 l hl => ?_
  simp only [keyLins, List.mem_append] at hl
  rcases hl with hl | hl
  · exact Lin.below_mono (StateBelow.lins hmk.1 l hl) h3
  · exact Lin.below_mono (StateBelow.lins hmk.2 l hl) h3

def msProg : Prog := program 512 msP id

/-- **Open.** On `IV2(D)` and `inner D 0^32`, the emitted program outputs `IV1(MS) ‖ IV2(MS)`,
`MS = HKDF-Extract(D, 0^32)` (RFC 8446 §7.1's master secret when `D` is the `derived` secret). -/
theorem ms_eval (D : List UInt8) (hD : D.length = 32) :
    ∀ t, t < (msSpec D).length →
      (msProg.outputs.getD t (Lin.const false)).val (msProg.eval (listInput (msInput D))) = (msSpec D).getD t false := by
  have := program_eval msP id (msInput D) (msSpec D) (by rw [msInput_length]; exact pfresh_msP) (msP_sound D hD)
  rwa [msInput_length] at this

/-! ## A1: the application traffic secrets, the client key states and the SATS commitment -/

/-- The Keccak-256 padding of `"pqtlsn/sats" ‖ SATS_0` (43 bytes). -/
def satsPad : List UInt8 := PqTlsn.Circuit.AppStage.satsPad32

def a1P : PB (List Lin) := do
  let s := inState 0
  let cats ← finishP s (inBytes 32 32)
  let sats ← finishP s (inBytes 64 32)
  let ck ← hmacKeyP cats
  let c ← PqTlsn.Circuit.AppStage.kP (constBytes satsDomain ++ sats ++ constBytes satsPad)
  pure (bytesLins cats ++ bytesLins sats ++ keyLins ck ++ bytesLins c)

def a1Input (MS hh : List UInt8) : List Bool :=
  stateBits (ivOut MS) ++ bytesBits (inner MS (labelInfo 32 "c ap traffic" hh)) ++
    bytesBits (inner MS (labelInfo 32 "s ap traffic" hh))

def a1Spec (MS hh : List UInt8) : List Bool :=
  let cats := deriveSecret MS "c ap traffic" hh
  let sats := deriveSecret MS "s ap traffic" hh
  bytesBits cats ++ bytesBits sats ++ keyBits cats ++ bytesBits (keccak256 (satsDomain ++ sats))

theorem a1Input_length (MS hh : List UInt8) : (a1Input MS hh).length = 768 := by
  simp [a1Input, stateBits_length, inner_bits]

theorem a1P_sound (MS hh : List UInt8) (hMS : MS.length = 32) :
    PSound a1P fun w o => (∀ t, t < (a1Input MS hh).length → w t = (a1Input MS hh).getD t false) →
      BitsDen w o (a1Spec MS hh) := by
  unfold a1P
  let S := deriveSecret MS "s ap traffic" hh
  have hlen : (satsDomain ++ S).length = 43 := by simp [S, satsDomain, deriveSecret_length]
  refine PSound.bind (outer_sound _ _ MS (labelInfo 32 "c ap traffic" hh) (by omega)) fun cats => ?_
  refine PSound.bind (outer_sound _ _ MS (labelInfo 32 "s ap traffic" hh) (by omega)) fun sats => ?_
  refine PSound.bind (hmacKeyP_sound cats (deriveSecret MS "c ap traffic" hh)) fun ck => ?_
  refine PSound.bind (PqTlsn.Circuit.AppStage.kP_sound _ (satsDomain ++ S) (by omega)) fun c => PSound.pure _ ?_
  intro w hc hck hsats hcats hw
  let IC := inner MS (labelInfo 32 "c ap traffic" hh)
  let IS := inner MS (labelInfo 32 "s ap traffic" hh)
  have hs := seg_state w _ hw (ivOut MS) (bytesBits IC ++ bytesBits IS) (by simp only [a1Input, List.append_assoc, IC, IS])
  have hic := seg_bytes w _ hw 32 (stateBits (ivOut MS)) (bytesBits IS) IC (by rw [stateBits_length])
    (by simp only [a1Input, List.append_assoc, IC, IS])
  have his := seg_bytes w _ hw 64 (stateBits (ivOut MS) ++ bytesBits IC) [] IS
    (by simp [stateBits_length, inner_bits, IC]) (by simp only [a1Input, List.append_nil, IC, IS])
  rw [inner_length] at hic his
  have kc := hcats hs hic
  have ks := hsats hs his
  rw [← deriveSecret_hmac] at kc ks
  have hblk := ((BsDen.const w satsDomain).append ks).append (BsDen.const w satsPad)
  have e : keccak256Block (satsDomain ++ S) = satsDomain ++ S ++ satsPad := by
    simp [keccak256Block, hlen, satsPad, PqTlsn.Circuit.AppStage.satsPad32, List.append_assoc]
  rw [← e] at hblk
  exact (((BitsDen.bytes kc).append (BitsDen.bytes ks)).append (BitsDen.key (hck kc))).append (BitsDen.bytes (hc hblk))

theorem pfresh_a1P : PFresh a1P 768 fun n o => ∀ l ∈ o, l.below n = true := by
  unfold a1P
  have hs := inState_below 0 768 (by decide)
  refine PFresh.bind (pfresh_finishP hs (inBytes_below 32 32 768 (by decide))) fun cats n1 h1 hcats => ?_
  refine PFresh.bind (pfresh_finishP (hs.mono h1) (inBytes_below 64 32 n1 (by omega))) fun sats n2 h2 hsats => ?_
  refine PFresh.bind (pfresh_hmacKeyP (hcats.mono h2)) fun ck n3 h3 hck => ?_
  refine PFresh.bind (PqTlsn.Circuit.AppStage.pfresh_kP (((BytesBelow.const _ _).append (hsats.mono h3)).append (BytesBelow.const _ _)))
    fun c n4 h4 hc => PFresh.pure _ fun n5 h5 l hl => ?_
  simp only [keyLins, List.mem_append] at hl
  rcases hl with ((hl | hl) | hl | hl) | hl
  · exact Lin.below_mono (BytesBelow.lins hcats l hl) (by omega)
  · exact Lin.below_mono (BytesBelow.lins hsats l hl) (by omega)
  · exact Lin.below_mono (StateBelow.lins hck.1 l hl) (by omega)
  · exact Lin.below_mono (StateBelow.lins hck.2 l hl) (by omega)
  · exact Lin.below_mono (BytesBelow.lins hc l hl) h5

def a1Prog : Prog := program 768 a1P id

/-- **A1.** On `IV2(MS)` and the inner digests of `MS` for `c ap traffic` and `s ap traffic`
(transcript hash `hh`), the emitted program outputs
`CATS_0 ‖ SATS_0 ‖ IV1(CATS_0) ‖ IV2(CATS_0) ‖ Keccak-256("pqtlsn/sats" ‖ SATS_0)`. -/
theorem a1_eval (MS hh : List UInt8) (hMS : MS.length = 32) :
    ∀ t, t < (a1Spec MS hh).length →
      (a1Prog.outputs.getD t (Lin.const false)).val (a1Prog.eval (listInput (a1Input MS hh))) = (a1Spec MS hh).getD t false := by
  have := program_eval a1P id (a1Input MS hh) (a1Spec MS hh) (by rw [a1Input_length]; exact pfresh_a1P) (a1P_sound MS hh hMS)
  rwa [a1Input_length] at this

/-! ## A2: the client write key and IV -/

def a2P : PB (List Lin) := do
  let s := inState 0
  let key ← finishP s (inBytes 32 32)
  let iv ← finishP s (inBytes 64 32)
  pure (bytesLins (key.take 32) ++ bytesLins (iv.take 12))

def a2Input (C : List UInt8) : List Bool :=
  stateBits (ivOut C) ++ bytesBits (inner C (labelInfo 32 "key" [])) ++ bytesBits (inner C (labelInfo 12 "iv" []))

def a2Spec (C : List UInt8) : List Bool := bytesBits (expandLabel C "key" [] 32) ++ bytesBits (expandLabel C "iv" [] 12)

theorem a2Input_length (C : List UInt8) : (a2Input C).length = 768 := by simp [a2Input, stateBits_length, inner_bits]

theorem a2P_sound (C : List UInt8) (hC : C.length = 32) :
    PSound a2P fun w o => (∀ t, t < (a2Input C).length → w t = (a2Input C).getD t false) → BitsDen w o (a2Spec C) := by
  unfold a2P
  refine PSound.bind (outer_sound _ _ C (labelInfo 32 "key" []) (by omega)) fun key => ?_
  refine PSound.bind (outer_sound _ _ C (labelInfo 12 "iv" []) (by omega)) fun iv => PSound.pure _ ?_
  intro w hiv hkey hw
  let IK := inner C (labelInfo 32 "key" [])
  let IV := inner C (labelInfo 12 "iv" [])
  have hs := seg_state w _ hw (ivOut C) (bytesBits IK ++ bytesBits IV) (by simp only [a2Input, List.append_assoc, IK, IV])
  have hik := seg_bytes w _ hw 32 (stateBits (ivOut C)) (bytesBits IV) IK (by rw [stateBits_length])
    (by simp only [a2Input, List.append_assoc, IK, IV])
  have hiv' := seg_bytes w _ hw 64 (stateBits (ivOut C) ++ bytesBits IK) [] IV
    (by simp [stateBits_length, inner_bits, IK]) (by simp only [a2Input, List.append_nil, IK, IV])
  rw [inner_length] at hik hiv'
  have k := (hkey hs hik).take 32
  have v := (hiv hs hiv').take 12
  exact (BitsDen.bytes k).append (BitsDen.bytes v)

theorem pfresh_a2P : PFresh a2P 768 fun n o => ∀ l ∈ o, l.below n = true := by
  unfold a2P
  have hs := inState_below 0 768 (by decide)
  refine PFresh.bind (pfresh_finishP hs (inBytes_below 32 32 768 (by decide))) fun key n1 h1 hkey => ?_
  refine PFresh.bind (pfresh_finishP (hs.mono h1) (inBytes_below 64 32 n1 (by omega))) fun iv n2 h2 hiv =>
    PFresh.pure _ fun n3 h3 l hl => ?_
  simp only [List.mem_append] at hl
  rcases hl with hl | hl
  · exact Lin.below_mono (BytesBelow.lins (hkey.take 32) l hl) (by omega)
  · exact Lin.below_mono (BytesBelow.lins (hiv.take 12) l hl) (by omega)

def a2Prog : Prog := program 768 a2P id

/-- **A2.** On `IV2(C)` and the inner digests of `C` for `key` and `iv`, the emitted program outputs
`HKDF-Expand-Label(C, "key", "", 32) ‖ HKDF-Expand-Label(C, "iv", "", 12)` (RFC 8446 §7.3). -/
theorem a2_eval (C : List UInt8) (hC : C.length = 32) :
    ∀ t, t < (a2Spec C).length →
      (a2Prog.outputs.getD t (Lin.const false)).val (a2Prog.eval (listInput (a2Input C))) = (a2Spec C).getD t false := by
  have := program_eval a2P id (a2Input C) (a2Spec C) (by rw [a2Input_length]; exact pfresh_a2P) (a2P_sound C hC)
  rwa [a2Input_length] at this

/-! ## H1: the handshake secret's key states -/

def h1P (k n : Nat) : PB (List Lin) := do
  let ms ← forP (decodeP k n) (List.range 256)
  let m : List Byte := (List.range 32).map fun t => Vector.ofFn fun b : Fin 8 => ms.getD (8 * t + b.val) (Lin.const false)
  let K ← gP (m ++ inBytes (ekBase k n) 32 ++ constBytes ([0x06] ++ List.replicate 6 0 ++ [0x80]))
  let salt ← hmacKeyP (constBytes earlyDerived)
  let hs ← hmacP salt K
  let hk ← hmacKeyP hs
  pure (keyLins hk)

/-- `IV1(HS) ‖ IV2(HS)` for `HS = HKDF-Extract(Derive-Secret(Early, "derived", ""), K)`,
`K = SHA3-512(m ‖ H(ek))[..32]`. -/
def h1Spec (m ekh : List UInt8) : List Bool := keyBits (hkdfExtract earlyDerived ((sha3_512 (m ++ ekh)).take 32))

theorem h1P_sound (k n : Nat) (rs : Nat → Nat → Nat) (ekh : List UInt8) (hekh : ekh.length = 32) :
    PSound (h1P k n) fun w o =>
      (∀ p, p ≤ n → ∀ i, i < 256 → ∀ j, j < k + 2 → w (shareWire k p i j) = (rs p i).testBit j) →
      BsDen w (inBytes (ekBase k n) 32) ekh → BitsDen w o (h1Spec (msgOf k n rs) ekh) := by
  unfold h1P
  have hmsg : (msgOf k n rs ++ ekh).length ≤ 70 := by simp [msgOf, hekh]
  let K := (sha3_512 (msgOf k n rs ++ ekh)).take 32
  let HS := hkdfExtract earlyDerived K
  refine PSound.bind (PSound.forP _ (fun i w o => (∀ p, p ≤ n → ∀ j, j < k + 2 →
    w (shareWire k p i j) = (rs p i).testBit j) → o.val w = mbit k n rs i) (decodeP_sound k n · rs) _) fun ms => ?_
  refine PSound.bind (gP_sound _ (msgOf k n rs ++ ekh) hmsg) fun Kf => ?_
  refine PSound.bind (hmacKeyP_sound _ earlyDerived) fun salt => ?_
  refine PSound.bind (hmacP_sound salt Kf earlyDerived K (by rw [earlyDerived_length]; omega)) fun hs => ?_
  refine PSound.bind (hmacKeyP_sound hs HS) fun hk => PSound.pure _ ?_
  intro w hhk hhs hsalt hK hms hw hekhw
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
  exact BitsDen.key (hhk (hhs (hsalt (BsDen.const w earlyDerived)) (hK hblk)))

theorem pfresh_h1P (k n : Nat) : PFresh (h1P k n) (shareBits k n + 256) fun m o => ∀ l ∈ o, l.below m = true := by
  unfold h1P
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
  refine PFresh.bind (pfresh_gP ((hm.append hek).append (BytesBelow.const _ _))) fun K n2 h2 hK => ?_
  refine PFresh.bind (pfresh_hmacKeyP (BytesBelow.const _ _)) fun salt n3 h3 hsalt => ?_
  refine PFresh.bind (pfresh_hmacP hsalt (hK.mono h3)) fun hs n4 h4 hhs => ?_
  refine PFresh.bind (pfresh_hmacKeyP hhs) fun hk n5 h5 hhk => PFresh.pure _ fun n6 h6 l hl => ?_
  simp only [keyLins, List.mem_append] at hl
  rcases hl with hl | hl
  · exact Lin.below_mono (StateBelow.lins hhk.1 l hl) h6
  · exact Lin.below_mono (StateBelow.lins hhk.2 l hl) h6

def h1Prog (k n : Nat) : Prog := program (shareBits k n + 256) (h1P k n) id

theorem h1Prog_wf (k n : Nat) : (h1Prog k n).Wf = true := PFresh.wf (pfresh_h1P k n) _

/-- **H1.** Evaluating `h1Prog k n` from the parties' rounded shares `rs p i` (as for the handshake
program) and `H(ek)`, the outputs are `IV1(HS) ‖ IV2(HS)` (word `i` bit `j` of each at `32 i + j`)
for the handshake secret `HS = HKDF-Extract(Derive-Secret(Early, "derived", ""), K)` of
`K = SHA3-512(m ‖ H(ek))[..32]`, `m` the decode of the shares. -/
theorem h1_eval (k n : Nat) (rs : Nat → Nat → Nat) (ekh : List UInt8) (hekh : ekh.length = 32) :
    ∀ t, t < 512 →
      ((h1Prog k n).outputs.getD t (Lin.const false)).val ((h1Prog k n).eval (hsInput k n rs ekh [])) =
        (h1Spec (msgOf k n rs) ekh).getD t false := by
  intro t ht
  let w := (h1Prog k n).eval (hsInput k n rs ekh [])
  have hin : ∀ t, t < shareBits k n + 256 → w t = hsInput k n rs ekh [] t :=
    fun t ht => (h1Prog k n).eval_input (h1Prog_wf k n) _ t ht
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
  rw [hekh] at hek
  have h := (h1P_sound k n rs ekh hekh).program _ _ w ((h1Prog k n).eval_sat (h1Prog_wf k n) _) hshares hek
  show (((h1P k n).run (shareBits k n + 256)).val.getD t (Lin.const false)).val w = _
  exact h.2 t (by rw [h.1]; simpa [h1Spec, keyBits, stateBits_length] using ht)

end PqTlsn.Circuit.KeySchedule
