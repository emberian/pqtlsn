import PqTlsn.Circuit.XorAnd
import PqTlsn.Spec.ChaCha20

/-! # `PqTlsn.Circuit.ChaCha20` — the ChaCha20 block function as AND constraints over `GF(2)`

Words are `PqTlsn.Circuit.XorAnd.Word`; XOR and rotations are forms, every addition modulo `2^32`
is `addW` (31 AND rows). Inputs: key word `i` bit `j` at wire `32 i + j` (`i < 8`), the block
counter at `256 + j`, nonce word `i` at `288 + 32 i + j`; output `32 i + j` is bit `j` of word `i`
of `PqTlsn.Spec.ChaCha20.block`. The counter is an input so one artifact serves every block; the
engines pass it as public bits, which the replay folds. `chacha_circuit_eval` says that
evaluating the emitted rows in order computes `block`. -/

namespace PqTlsn.Circuit.ChaCha20

open PqTlsn.Circuit.XorAnd
open PqTlsn.Spec.ChaCha20 (State rotl qr doubleRound rounds initState block)

set_option autoImplicit false

/-- `x` rotated left by `r < 32`. -/
def rotlW (x : Word) (r : Nat) : Word :=
  Vector.ofFn fun i => x[(i.val + (32 - r)) % 32]'(Nat.mod_lt _ (by decide))

/-- Every word of `s` denotes the matching word of `S`. -/
def Den16 (w : Nat → Bool) (s : Vector Word 16) (S : State) : Prop :=
  ∀ (i : Nat) (h : i < 16), Denotes w s[i] S[i]

theorem rotl_bit (u : UInt32) (r : Nat) (hr : r < 32) (i : Nat) (hi : i < 32) :
    (rotl u r).toBitVec.getLsbD i = u.toBitVec.getLsbD ((i + (32 - r)) % 32) := by
  simp only [rotl, UInt32.toBitVec_ofBitVec, BitVec.getLsbD_rotateLeft]
  split
  · congr 1; omega
  · simp only [hi, decide_true, Bool.true_and]; congr 1; omega

theorem _root_.PqTlsn.Circuit.XorAnd.Denotes.rotl {w : Nat → Bool} {x : Word} {u : UInt32} (hx : Denotes w x u) (r : Nat) (hr : r < 32) :
    Denotes w (rotlW x r) (PqTlsn.Spec.ChaCha20.rotl u r) := fun i h => by
  simp only [rotlW, Vector.getElem_ofFn]
  rw [hx _ (Nat.mod_lt _ (by decide)), rotl_bit u r hr i h]

theorem Den16.set {w : Nat → Bool} {s : Vector Word 16} {S : State} (hs : Den16 w s S) (a : Fin 16)
    {x : Word} {v : UInt32} (hx : Denotes w x v) : Den16 w (s.set a x) (S.set a v) := fun i h => by
  by_cases hi : i = a.val
  · subst hi; simpa using hx
  · rw [Vector.getElem_set_ne _ _ (Ne.symm hi), Vector.getElem_set_ne _ _ (Ne.symm hi)]
    exact hs i h

/-! ## The circuit -/

/-- One quarter round. The XOR-rotated words get their own wires (`commitV`, linear rows, no
AND), so later forms read one wire per bit instead of the whole history of the word. -/
def qrW (s : Vector Word 16) (a b c d : Fin 16) : B (Vector Word 16) := do
  let sa ← addW s[a] s[b]
  let sd ← commitV (rotlW (xorW s[d] sa) 16)
  let sc ← addW s[c] sd
  let sb ← commitV (rotlW (xorW s[b] sc) 12)
  let sa' ← addW sa sb
  let sd' ← commitV (rotlW (xorW sd sa') 8)
  let sc' ← addW sc sd'
  let sb' ← commitV (rotlW (xorW sb sc') 7)
  pure ((((s.set a sa').set b sb').set c sc').set d sd')

def doubleRoundW (s : Vector Word 16) : B (Vector Word 16) := do
  let s ← qrW s 0 4 8 12
  let s ← qrW s 1 5 9 13
  let s ← qrW s 2 6 10 14
  let s ← qrW s 3 7 11 15
  let s ← qrW s 0 5 10 15
  let s ← qrW s 1 6 11 12
  let s ← qrW s 2 7 8 13
  qrW s 3 4 9 14

def roundsW : Nat → Vector Word 16 → B (Vector Word 16)
  | 0, s => pure s
  | n + 1, s => do
    let t ← doubleRoundW s
    roundsW n t

/-- The final additions `s[i] + s₀[i]`. -/
def feedW (s s₀ : Vector Word 16) : B (Vector Word 16) := do
  let l ← forB (fun i : Fin 16 => addW s[i] s₀[i]) (List.finRange 16)
  pure (Vector.ofFn fun i => l.getD i.val (constW 0))

def blockW (s₀ : Vector Word 16) : B (Vector Word 16) := do
  let s ← roundsW 10 s₀
  feedW s s₀

/-- The initial state on the input wires. -/
def initW : Vector Word 16 :=
  #v[constW 0x61707865, constW 0x3320646e, constW 0x79622d32, constW 0x6b206574,
     inputW 0, inputW 32, inputW 64, inputW 96, inputW 128, inputW 160, inputW 192, inputW 224,
     inputW 256, inputW 288, inputW 320, inputW 352]

/-! ## Soundness -/

theorem Denotes.commit {x : Word} {v : UInt32} :
    Sound (commitV x) fun w y => Denotes w x v → Denotes w y v :=
  (commitV_sound x).mono fun w y hy hx i hi => by rw [hy i hi]; exact hx i hi

theorem qrW_sound (s : Vector Word 16) (S : State) (a b c d : Fin 16) :
    Sound (qrW s a b c d) fun w z => Den16 w s S → Den16 w z (qr S a b c d) := by
  unfold qrW
  let A := S[a] + S[b]
  let D := PqTlsn.Spec.ChaCha20.rotl (S[d] ^^^ A) 16
  let C := S[c] + D
  let Bv := PqTlsn.Spec.ChaCha20.rotl (S[b] ^^^ C) 12
  let A' := A + Bv
  let D' := PqTlsn.Spec.ChaCha20.rotl (D ^^^ A') 8
  let C' := C + D'
  let B' := PqTlsn.Spec.ChaCha20.rotl (Bv ^^^ C') 7
  refine Sound.bind (Denotes.add (u := S[a]) (v := S[b])) fun sa => ?_
  refine Sound.bind (Denotes.commit (v := D)) fun sd => ?_
  refine Sound.bind (Denotes.add (u := S[c]) (v := D)) fun sc => ?_
  refine Sound.bind (Denotes.commit (v := Bv)) fun sb => ?_
  refine Sound.bind (Denotes.add (u := A) (v := Bv)) fun sa' => ?_
  refine Sound.bind (Denotes.commit (v := D')) fun sd' => ?_
  refine Sound.bind (Denotes.add (u := C) (v := D')) fun sc' => ?_
  refine Sound.bind (Denotes.commit (v := B')) fun sb' => Sound.pure _ ?_
  intro w hb' hc' hd' ha' hb hc hd ha hs
  have da : Denotes w sa A := ha (hs a a.2) (hs b b.2)
  have dd : Denotes w sd D := hd (((hs d d.2).xor da).rotl 16 (by decide))
  have dc : Denotes w sc C := hc (hs c c.2) dd
  have db : Denotes w sb Bv := hb (((hs b b.2).xor dc).rotl 12 (by decide))
  have da' : Denotes w sa' A' := ha' da db
  have dd' : Denotes w sd' D' := hd' ((dd.xor da').rotl 8 (by decide))
  have dc' : Denotes w sc' C' := hc' dc dd'
  have db' : Denotes w sb' B' := hb' ((db.xor dc').rotl 7 (by decide))
  exact (((hs.set a da').set b db').set c dc').set d dd'

theorem doubleRoundW_sound (s : Vector Word 16) (S : State) :
    Sound (doubleRoundW s) fun w z => Den16 w s S → Den16 w z (doubleRound S) := by
  unfold doubleRoundW
  let S1 := qr S 0 4 8 12
  let S2 := qr S1 1 5 9 13
  let S3 := qr S2 2 6 10 14
  let S4 := qr S3 3 7 11 15
  let S5 := qr S4 0 5 10 15
  let S6 := qr S5 1 6 11 12
  let S7 := qr S6 2 7 8 13
  refine Sound.bind (qrW_sound s S 0 4 8 12) fun s1 => ?_
  refine Sound.bind (qrW_sound s1 S1 1 5 9 13) fun s2 => ?_
  refine Sound.bind (qrW_sound s2 S2 2 6 10 14) fun s3 => ?_
  refine Sound.bind (qrW_sound s3 S3 3 7 11 15) fun s4 => ?_
  refine Sound.bind (qrW_sound s4 S4 0 5 10 15) fun s5 => ?_
  refine Sound.bind (qrW_sound s5 S5 1 6 11 12) fun s6 => ?_
  refine Sound.bind (qrW_sound s6 S6 2 7 8 13) fun s7 => ?_
  refine (qrW_sound s7 S7 3 4 9 14).mono ?_
  intro w z h8 h7 h6 h5 h4 h3 h2 h1 hs
  exact h8 (h7 (h6 (h5 (h4 (h3 (h2 (h1 hs)))))))

theorem roundsW_sound : ∀ (n : Nat) (s : Vector Word 16) (S : State),
    Sound (roundsW n s) fun w z => Den16 w s S → Den16 w z (rounds n S)
  | 0, _, _ => Sound.pure _ fun _ hs => hs
  | n + 1, s, S => by
    refine Sound.bind (doubleRoundW_sound s S) fun t => (roundsW_sound n t (doubleRound S)).mono ?_
    intro w z hz ht hs
    exact hz (ht hs)

theorem feedW_sound (s s₀ : Vector Word 16) (S S₀ : State) :
    Sound (feedW s s₀) fun w z => Den16 w s S → Den16 w s₀ S₀ →
      Den16 w z (Vector.ofFn fun i => S[i] + S₀[i]) := by
  unfold feedW
  refine Sound.bind (Sound.forB _ (fun (i : Fin 16) w z => Denotes w s[i] S[i] → Denotes w s₀[i] S₀[i] →
    Denotes w z (S[i] + S₀[i])) (fun i => Denotes.add) _) fun l => Sound.pure _ ?_
  intro w hl hs hs₀ i hi
  simp only [Vector.getElem_ofFn]
  have := hl.2 i (by simpa using hi) (constW 0)
  simp only [List.getElem_finRange, Fin.getElem_fin, Fin.val_cast] at this
  exact this (hs i hi) (hs₀ i hi)

/-! ## Well-formedness -/

def Below16 (k : Nat) (s : Vector Word 16) : Prop := ∀ (i : Nat) (h : i < 16), WordBelow k s[i]

theorem Below16.mono {k k' : Nat} {s : Vector Word 16} (h : Below16 k s) (hk : k ≤ k') : Below16 k' s :=
  fun i hi => (h i hi).mono hk

theorem _root_.PqTlsn.Circuit.XorAnd.WordBelow.rotl {k : Nat} {x : Word} (hx : WordBelow k x) (r : Nat) : WordBelow k (rotlW x r) :=
  fun i hi => by simp only [rotlW, Vector.getElem_ofFn]; exact hx _ _

theorem Below16.set {k : Nat} {s : Vector Word 16} (hs : Below16 k s) (a : Fin 16) {x : Word}
    (hx : WordBelow k x) : Below16 k (s.set a x) := fun i h => by
  by_cases hi : i = a.val
  · subst hi; simpa using hx
  · rw [Vector.getElem_set_ne _ _ (Ne.symm hi)]; exact hs i h

theorem fresh_commitW {x : Word} {k : Nat} (hx : WordBelow k x) :
    Fresh (commitV x) k fun n y => WordBelow n y := fresh_commitV hx

theorem fresh_qrW {s : Vector Word 16} {k : Nat} (hs : Below16 k s) (a b c d : Fin 16) :
    Fresh (qrW s a b c d) k fun n z => Below16 n z := by
  unfold qrW
  refine Fresh.bind (fresh_addW (hs a a.2) (hs b b.2)) fun sa n1 h1 hsa => ?_
  have hs1 := hs.mono h1
  refine Fresh.bind (fresh_commitW (((hs1 d d.2).xor hsa).rotl 16)) fun sd n2 h2 hsd => ?_
  have hs2 := hs1.mono h2
  refine Fresh.bind (fresh_addW (hs2 c c.2) hsd) fun sc n3 h3 hsc => ?_
  have hs3 := hs2.mono h3
  refine Fresh.bind (fresh_commitW (((hs3 b b.2).xor hsc).rotl 12)) fun sb n4 h4 hsb => ?_
  refine Fresh.bind (fresh_addW (((hsa.mono h2).mono h3).mono h4) hsb) fun sa' n5 h5 hsa' => ?_
  refine Fresh.bind (fresh_commitW ((((((hsd.mono h3).mono h4).mono h5)).xor hsa').rotl 8)) fun sd' n6 h6 hsd' => ?_
  refine Fresh.bind (fresh_addW ((((hsc.mono h4).mono h5).mono h6)) hsd') fun sc' n7 h7 hsc' => ?_
  refine Fresh.bind (fresh_commitW ((((((hsb.mono h5).mono h6).mono h7)).xor hsc').rotl 7)) fun sb' n8 h8 hsb' =>
    Fresh.pure _ fun n9 h9 => ?_
  exact ((((hs.mono (by omega)).set a (hsa'.mono (by omega))).set b (hsb'.mono h9)).set c
    (hsc'.mono (by omega))).set d (hsd'.mono (by omega))

theorem fresh_doubleRoundW {s : Vector Word 16} {k : Nat} (hs : Below16 k s) :
    Fresh (doubleRoundW s) k fun n z => Below16 n z := by
  unfold doubleRoundW
  exact Fresh.bind (fresh_qrW hs _ _ _ _) fun _ _ _ h1 => Fresh.bind (fresh_qrW h1 _ _ _ _) fun _ _ _ h2 =>
    Fresh.bind (fresh_qrW h2 _ _ _ _) fun _ _ _ h3 => Fresh.bind (fresh_qrW h3 _ _ _ _) fun _ _ _ h4 =>
    Fresh.bind (fresh_qrW h4 _ _ _ _) fun _ _ _ h5 => Fresh.bind (fresh_qrW h5 _ _ _ _) fun _ _ _ h6 =>
    Fresh.bind (fresh_qrW h6 _ _ _ _) fun _ _ _ h7 => fresh_qrW h7 _ _ _ _

theorem fresh_roundsW : ∀ (n : Nat) {s : Vector Word 16} {k : Nat}, Below16 k s →
    Fresh (roundsW n s) k fun m z => Below16 m z
  | 0, _, _, hs => Fresh.pure _ fun _ hm => hs.mono hm
  | n + 1, _, _, hs => Fresh.bind (fresh_doubleRoundW hs) fun _ _ _ ht => fresh_roundsW n ht

theorem fresh_feedW {s s₀ : Vector Word 16} {k : Nat} (hs : Below16 k s) (hs₀ : Below16 k s₀) :
    Fresh (feedW s s₀) k fun n z => Below16 n z := by
  unfold feedW
  refine Fresh.bind (fresh_forB _ (fun n z => WordBelow n z) (fun _ _ _ h hb => hb.mono h)
    (fun (i : Fin 16) => fresh_addW (hs i i.2) (hs₀ i i.2)) _) fun l n _ hl => Fresh.pure _ fun n' hn' i hi => ?_
  simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
  cases hg : l[i]? with
  | none => exact WordBelow.const _ 0
  | some o => exact (hl o (List.mem_of_getElem? hg)).mono hn'

/-! ## The emitted circuit -/

/-- The builder's circuit: 384 inputs (key, counter, nonce), the twenty rounds and the final
additions, and the 512 output forms. -/
def chachaRaw : Circuit :=
  circuit 384 (blockW initW) fun s => s.toList.flatMap fun x => x.toList

def chachaCircuit : Circuit := chachaRaw.norm

theorem initW_below : Below16 384 initW := fun i hi => by
  match i, hi with
  | 0, _ | 1, _ | 2, _ | 3, _ => exact WordBelow.const _ _
  | 4, _ | 5, _ | 6, _ | 7, _ | 8, _ | 9, _ | 10, _ | 11, _ | 12, _ | 13, _ | 14, _ | 15, _ =>
    exact WordBelow.input (by decide)
  | n + 16, h => exact absurd h (by omega)

theorem chachaRaw_wf : chachaRaw.Wf = true :=
  Fresh.wf (Fresh.bind (fresh_roundsW 10 initW_below) fun _ _ hkn ht =>
    fresh_feedW ht (initW_below.mono hkn)) _

theorem chachaCircuit_wf : chachaCircuit.Wf = true := Circuit.wf_norm chachaRaw_wf

/-- The input bits for `(key, ctr, nonce)`. -/
def chachaInput (key : Vector UInt32 8) (ctr : UInt32) (nonce : Vector UInt32 3) (t : Nat) : Bool :=
  if h : t < 256 then key[t / 32].toBitVec.getLsbD (t % 32)
  else if t < 288 then ctr.toBitVec.getLsbD (t - 256)
  else if h' : t < 384 then nonce[(t - 288) / 32].toBitVec.getLsbD ((t - 288) % 32) else false

theorem initW_den (w : Nat → Bool) (key : Vector UInt32 8) (ctr : UInt32) (nonce : Vector UInt32 3)
    (hw : ∀ t, t < 384 → w t = chachaInput key ctr nonce t) : Den16 w initW (initState key ctr nonce) := by
  have inp : ∀ (base : Nat) (v : UInt32), (∀ j, j < 32 → w (base + j) = v.toBitVec.getLsbD j) →
      Denotes w (inputW base) v := fun base v h j hj => by
    simp only [inputW, Vector.getElem_ofFn, Lin.val_wire]; exact h j hj
  have key_bit : ∀ (i : Nat) (hi : i < 8) (j : Nat), j < 32 → w (32 * i + j) = key[i].toBitVec.getLsbD j :=
    fun i hi j hj => by
      rw [hw _ (by omega)]
      have e1 : (32 * i + j) / 32 = i := by omega
      have e2 : (32 * i + j) % 32 = j := by omega
      simp [chachaInput, show 32 * i + j < 256 by omega, e1, e2]
  have nonce_bit : ∀ (i : Nat) (hi : i < 3) (j : Nat), j < 32 →
      w (288 + 32 * i + j) = nonce[i].toBitVec.getLsbD j := fun i hi j hj => by
    rw [hw _ (by omega)]
    have e1 : (288 + 32 * i + j - 288) / 32 = i := by omega
    have e2 : (288 + 32 * i + j - 288) % 32 = j := by omega
    simp [chachaInput, show ¬ 288 + 32 * i + j < 256 by omega, show ¬ 288 + 32 * i + j < 288 by omega,
      show 288 + 32 * i + j < 384 by omega, e1, e2]
  intro i hi
  match i, hi with
  | 0, _ => exact Denotes.const w 0x61707865
  | 1, _ => exact Denotes.const w 0x3320646e
  | 2, _ => exact Denotes.const w 0x79622d32
  | 3, _ => exact Denotes.const w 0x6b206574
  | 4, _ => exact inp 0 _ fun j hj => by simpa [initState] using key_bit 0 (by decide) j hj
  | 5, _ => exact inp 32 _ fun j hj => by simpa [initState] using key_bit 1 (by decide) j hj
  | 6, _ => exact inp 64 _ fun j hj => by simpa [initState] using key_bit 2 (by decide) j hj
  | 7, _ => exact inp 96 _ fun j hj => by simpa [initState] using key_bit 3 (by decide) j hj
  | 8, _ => exact inp 128 _ fun j hj => by simpa [initState] using key_bit 4 (by decide) j hj
  | 9, _ => exact inp 160 _ fun j hj => by simpa [initState] using key_bit 5 (by decide) j hj
  | 10, _ => exact inp 192 _ fun j hj => by simpa [initState] using key_bit 6 (by decide) j hj
  | 11, _ => exact inp 224 _ fun j hj => by simpa [initState] using key_bit 7 (by decide) j hj
  | 12, _ =>
    refine inp 256 _ fun j hj => ?_
    rw [hw _ (by omega)]
    simp [initState, chachaInput, show ¬ 256 + j < 256 by omega, show 256 + j < 288 by omega]
  | 13, _ => exact inp 288 _ fun j hj => by simpa [initState] using nonce_bit 0 (by decide) j hj
  | 14, _ => exact inp 320 _ fun j hj => by simpa [initState, Nat.add_assoc] using nonce_bit 1 (by decide) j hj
  | 15, _ => exact inp 352 _ fun j hj => by simpa [initState, Nat.add_assoc] using nonce_bit 2 (by decide) j hj
  | n + 16, h => exact absurd h (by omega)

/-- **The emitted circuit computes the ChaCha20 block function.** Evaluating the rows of
`chachaCircuit` in order from the bits of `(key, ctr, nonce)` (what `pqtlsn-mpc` does with
`chacha20_block.xorand`), output `32 i + j` is bit `j` of word `i` of `block key ctr nonce`. -/
theorem chacha_circuit_eval (key : Vector UInt32 8) (ctr : UInt32) (nonce : Vector UInt32 3) :
    ∀ (i : Nat) (_ : i < 16) (j : Nat) (_ : j < 32),
      (chachaCircuit.outputs.getD (32 * i + j) (Lin.const false)).val
          (chachaCircuit.eval (chachaInput key ctr nonce)) = (block key ctr nonce)[i].toBitVec.getLsbD j := by
  intro i hi j hj
  rw [chachaCircuit, Circuit.output_norm, Circuit.eval_norm]
  have hsat := chachaRaw.eval_sat chachaRaw_wf (chachaInput key ctr nonce)
  have hin := initW_den (chachaRaw.eval (chachaInput key ctr nonce)) key ctr nonce
    fun t ht => chachaRaw.eval_input chachaRaw_wf _ t ht
  have h := (Sound.bind (roundsW_sound 10 initW (initState key ctr nonce)) fun s =>
    (feedW_sound s initW (rounds 10 (initState key ctr nonce)) (initState key ctr nonce)).mono
      fun w z hz hs hs₀ => hz (hs hs₀) hs₀ : Sound (blockW initW) fun w z => Den16 w initW (initState key ctr nonce) →
        Den16 w z (block key ctr nonce)).circuit 384 _ _ hsat hin
  show ((((blockW initW).run 384).val.toList.flatMap fun x => x.toList).getD (32 * i + j) (Lin.const false)).val _ = _
  rw [flatMap_getD_vec _ (constW 0) (fun j hj => by simp [constW]) i j hj]
  have e : ((blockW initW).run 384).val.toList.getD i (constW 0) = ((blockW initW).run 384).val[i] := by
    simp [List.getD_eq_getElem?_getD, hi]
  rw [e]
  exact h i hi j hj

end PqTlsn.Circuit.ChaCha20
