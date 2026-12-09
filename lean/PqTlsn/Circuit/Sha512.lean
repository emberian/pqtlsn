import PqTlsn.Circuit.XorAnd
import PqTlsn.Spec.Sha512

/-! # `PqTlsn.Circuit.Sha512` — the SHA-512 compression as AND constraints over `GF(2)`

The SHA-256 circuit of `PqTlsn.Circuit.Sha256` on 64-bit words: FIPS 180-4 §6.4.2, 80 rounds,
`Ch` and `Maj` one AND row per bit, every addition `addN` (63 AND rows). Inputs: `H_in` word `i`
bit `j` at wire `64 i + j`, block word `i` bit `j` at `512 + 64 i + j`; output `64 i + j` is bit
`j` of word `i` of `sha512Compress`. SHA-384 is this compression from its own initial value.
`sha512_circuit_eval` says that evaluating the emitted rows in order computes
`PqTlsn.Spec.Sha512.sha512Compress`. -/

namespace PqTlsn.Circuit.Sha512

open PqTlsn.Circuit.XorAnd
open PqTlsn.Spec.Sha512 (rotr bigSigma0 bigSigma1 smallSigma0 smallSigma1 chF majF shaK
  schedPrefix scheduleList roundStep roundState sha512Compress)

set_option autoImplicit false

/-! ## 64-bit words of forms -/

abbrev DWord := Vector Lin 64

/-- The forms of `x` evaluate to the bits of `v`. -/
def Den (w : Nat → Bool) (x : DWord) (v : UInt64) : Prop :=
  ∀ (i : Nat) (h : i < 64), x[i].val w = v.toBitVec.getLsbD i

def xorD (x y : DWord) : DWord := Vector.ofFn fun i => x[i].add y[i]
def constD (k : UInt64) : DWord := Vector.ofFn fun i => Lin.const (k.toBitVec.getLsbD i)
def rotrD (x : DWord) (r : Nat) : DWord :=
  Vector.ofFn fun i => x[(i.val + r) % 64]'(Nat.mod_lt _ (by decide))
def shrD (x : DWord) (r : Nat) : DWord :=
  Vector.ofFn fun i => if h : i.val + r < 64 then x[i.val + r] else Lin.const false
def inputD (base : Nat) : DWord := Vector.ofFn fun i => Lin.wire (base + i.val)

/-- `x AND y`, one row per bit. -/
def andD (x y : DWord) : B DWord := do
  let l ← forB (fun i : Fin 64 => emit x[i] y[i] (Lin.const false)) (List.finRange 64)
  pure (Vector.ofFn fun i => l.getD i.val (Lin.const false))

/-- Addition modulo `2^64`: 63 AND rows. -/
def addD (x y : DWord) : B DWord := addN (n := 62) x y

section
variable {w : Nat → Bool}

theorem Den.xor {x y : DWord} {u v : UInt64} (hx : Den w x u) (hy : Den w y v) : Den w (xorD x y) (u ^^^ v) :=
  fun i h => by simp [xorD, hx i h, hy i h]

theorem Den.const (w : Nat → Bool) (k : UInt64) : Den w (constD k) k := fun i h => by
  simp [constD, BitVec.getLsbD_eq_getElem h]

theorem rotr_bit (u : UInt64) (r : Nat) (_h : r < 64) (i : Nat) (hi : i < 64) :
    (rotr u r).toBitVec.getLsbD i = u.toBitVec.getLsbD ((i + r) % 64) := by
  simp only [rotr, UInt64.toBitVec_ofBitVec, BitVec.getLsbD_rotateRight]
  split
  · congr 1; omega
  · simp only [hi, decide_true, Bool.true_and]; congr 1; omega

theorem shr_bit (u : UInt64) (r : Nat) (h : r < 64) (i : Nat) :
    (u >>> UInt64.ofNat r).toBitVec.getLsbD i = u.toBitVec.getLsbD (r + i) := by
  have e1 : ((UInt64.ofNat r).toBitVec % 64).toNat = r := by
    simp [BitVec.toNat_umod]; omega
  rw [UInt64.toBitVec_shiftRight, BitVec.ushiftRight_eq', e1, BitVec.getLsbD_ushiftRight]

theorem Den.rotrS {x : DWord} {u : UInt64} (hx : Den w x u) (r : Nat) (h : r < 64) :
    Den w (rotrD x r) (rotr u r) := by
  intro i hi
  simp only [rotrD, Vector.getElem_ofFn]
  rw [hx _ (Nat.mod_lt _ (by decide)), rotr_bit u r h i hi]

theorem Den.shrS {x : DWord} {u : UInt64} (hx : Den w x u) (r : Nat) (h : r < 64) :
    Den w (shrD x r) (u >>> UInt64.ofNat r) := by
  intro i hi
  simp only [shrD, Vector.getElem_ofFn]
  rw [shr_bit u r h i]
  split
  · rw [hx _ (by omega), Nat.add_comm]
  · rw [Lin.val_const, BitVec.getLsbD_of_ge _ _ (by omega)]

end

theorem Den.and {x y : DWord} {u v : UInt64} :
    Sound (andD x y) fun w z => Den w x u → Den w y v → Den w z (u &&& v) := by
  unfold andD
  refine Sound.bind (Sound.forB _ (fun (i : Fin 64) w o => o.val w = (x[i].val w && y[i].val w))
    (fun i => (Sound.emit _ _ _).mono fun w o h => by simpa using h) _) fun l => Sound.pure _ ?_
  intro w hl hx hy i hi
  simp only [Vector.getElem_ofFn]
  have := hl.2 i (by simpa using hi) (Lin.const false)
  simp only [List.getElem_finRange, Fin.getElem_fin, Fin.val_cast] at this
  rw [this, hx i hi, hy i hi, UInt64.toBitVec_and, BitVec.getLsbD_and]

theorem Den.add {x y : DWord} {u v : UInt64} :
    Sound (addD x y) fun w z => Den w x u → Den w y v → Den w z (u + v) :=
  (addN_sound (n := 62) (X := u.toBitVec) (Y := v.toBitVec)).mono fun w z h hx hy i hi => by
    rw [UInt64.toBitVec_add]; exact h hx hy i hi

abbrev DBelow (k : Nat) (x : DWord) : Prop := VBelow k x

theorem DBelow.mono {k k' : Nat} {x : DWord} (h : DBelow k x) (hk : k ≤ k') : DBelow k' x :=
  VBelow.mono h hk
theorem DBelow.xor {k : Nat} {x y : DWord} (hx : DBelow k x) (hy : DBelow k y) : DBelow k (xorD x y) :=
  fun i hi => by simp only [xorD, Vector.getElem_ofFn]; exact Lin.below_add (hx i hi) (hy i hi)
theorem DBelow.const (k : Nat) (c : UInt64) : DBelow k (constD c) := fun i hi => by simp [constD]
theorem DBelow.rotr {k : Nat} {x : DWord} (hx : DBelow k x) (r : Nat) : DBelow k (rotrD x r) :=
  fun i hi => by simp only [rotrD, Vector.getElem_ofFn]; exact hx _ _
theorem DBelow.shr {k : Nat} {x : DWord} (hx : DBelow k x) (r : Nat) : DBelow k (shrD x r) :=
  fun i hi => by
    simp only [shrD, Vector.getElem_ofFn]
    split
    · exact hx _ _
    · rfl
theorem DBelow.input {k base : Nat} (h : base + 64 ≤ k) : DBelow k (inputD base) := fun i hi => by
  simp [inputD, Lin.below, Lin.wire]; omega

theorem fresh_andD {x y : DWord} {k : Nat} (hx : DBelow k x) (hy : DBelow k y) :
    Fresh (andD x y) k fun n z => DBelow n z := by
  unfold andD
  refine Fresh.bind (fresh_forB _ (fun n o => o.below n = true) (fun _ _ _ h hb => Lin.below_mono hb h)
    (fun (i : Fin 64) => fresh_emit (hx i i.2) (hy i i.2) rfl) _) fun l n _ hl =>
      Fresh.pure _ fun n' hn' i hi => ?_
  simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
  cases hg : l[i]? with
  | none => rfl
  | some o => exact Lin.below_mono (hl o (List.mem_of_getElem? hg)) hn'

theorem fresh_addD {x y : DWord} {k : Nat} (hx : DBelow k x) (hy : DBelow k y) :
    Fresh (addD x y) k fun n z => DBelow n z :=
  fresh_addN (n := 62) hx hy

/-! ## The circuit -/

def zeroD : DWord := constD 0

def bigS0W (x : DWord) : DWord := xorD (xorD (rotrD x 28) (rotrD x 34)) (rotrD x 39)
def bigS1W (x : DWord) : DWord := xorD (xorD (rotrD x 14) (rotrD x 18)) (rotrD x 41)
def smallS0W (x : DWord) : DWord := xorD (xorD (rotrD x 1) (rotrD x 8)) (shrD x 7)
def smallS1W (x : DWord) : DWord := xorD (xorD (rotrD x 19) (rotrD x 61)) (shrD x 6)

def chW (e f g : DWord) : B DWord := do
  let t ← andD e (xorD f g)
  pure (xorD g t)

def majW (a b c : DWord) : B DWord := do
  let t ← andD (xorD a b) (xorD b c)
  pure (xorD b t)

/-- `W_0 .. W_(15 + n)`, as `schedPrefix`, summing `W_(t-16) + σ0(W_(t-15)) + W_(t-7) + σ1(W_(t-2))`
oldest first, so that public (padding) words combine before secret ones. -/
def schedW (m : Vector DWord 16) : Nat → B (List DWord)
  | 0 => pure m.toList
  | n + 1 => do
    let ws ← schedW m n
    let s1 ← addD (ws.getD n zeroD) (smallS0W (ws.getD (n + 1) zeroD))
    let s2 ← addD s1 (ws.getD (n + 9) zeroD)
    let s3 ← addD s2 (smallS1W (ws.getD (n + 14) zeroD))
    pure (ws ++ [s3])

/-- One round, as `roundStep`, with `T1 = (h + Σ1(e) + Ch(e, f, g)) + (W_t + K_t)`: when `W_t` is
public (padding) the sum `W_t + K_t` is public and costs nothing. -/
def roundW (s : Vector DWord 8) (k : UInt64) (wt : DWord) : B (Vector DWord 8) := do
  let kw ← addD wt (constD k)
  let t1a ← addD s[7] (bigS1W s[4])
  let ch ← chW s[4] s[5] s[6]
  let t1b ← addD t1a ch
  let t1 ← addD t1b kw
  let maj ← majW s[0] s[1] s[2]
  let t2 ← addD (bigS0W s[0]) maj
  let a ← addD t1 t2
  let e ← addD s[3] t1
  pure #v[a, s[0], s[1], s[2], e, s[4], s[5], s[6]]

/-- The working variables entering round `t`, as `roundState`. -/
def roundsW (hin : Vector DWord 8) (ws : List DWord) : Nat → B (Vector DWord 8)
  | 0 => pure hin
  | t + 1 => do
    let s ← roundsW hin ws t
    roundW s (shaK.getD t 0) (ws.getD t zeroD)

/-- `H_out[i] = H_in[i] + v[i]` for `i < 8`, the result listing `H_out[i] .. H_out[7]`. -/
def feedW (hin v : Vector DWord 8) (i : Nat) : B (List DWord) :=
  if h : i < 8 then do
    let o ← addD hin[i] v[i]
    let os ← feedW hin v (i + 1)
    pure (o :: os)
  else pure []
termination_by 8 - i

def compressW (hin : Vector DWord 8) (m : Vector DWord 16) : B (List DWord) := do
  let ws ← schedW m 64
  let v ← roundsW hin ws 80
  feedW hin v 0

def hinW : Vector DWord 8 := Vector.ofFn fun i => inputD (64 * i.val)
def blockW : Vector DWord 16 := Vector.ofFn fun i => inputD (512 + 64 * i.val)

/-- The builder's run from the 1536 input wires. -/
def shaRun : Out (List DWord) := (compressW hinW blockW).run 1536

/-- The builder's circuit: 1536 inputs, the rows of `shaRun`, and its 256 output forms (word `i`,
bit `j` at position `32 i + j`). -/
def shaRaw : Circuit :=
  circuit 1536 (compressW hinW blockW) fun out => out.flatMap fun x => x.toList

/-- The emitted circuit: `shaRaw` with every form normalised. -/
def shaCircuit : Circuit := shaRaw.norm

/-! ## Bit lemmas for the specification's word functions -/

theorem chF_eq (e f g : UInt64) : chF e f g = g ^^^ (e &&& (f ^^^ g)) := by
  unfold chF; apply UInt64.toBitVec_inj.mp; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt64.toBitVec_xor, UInt64.toBitVec_and, UInt64.toBitVec_not, BitVec.getLsbD_xor,
    BitVec.getLsbD_and, BitVec.getLsbD_not, hi, decide_true, Bool.true_and]
  cases e.toBitVec.getLsbD i <;> cases f.toBitVec.getLsbD i <;> cases g.toBitVec.getLsbD i <;> rfl

theorem majF_eq (a b c : UInt64) : majF a b c = b ^^^ ((a ^^^ b) &&& (b ^^^ c)) := by
  unfold majF; apply UInt64.toBitVec_inj.mp; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt64.toBitVec_xor, UInt64.toBitVec_and, BitVec.getLsbD_xor, BitVec.getLsbD_and]
  cases a.toBitVec.getLsbD i <;> cases b.toBitVec.getLsbD i <;> cases c.toBitVec.getLsbD i <;> rfl

/-! ## Soundness of the word functions -/

section
variable {w : Nat → Bool}

theorem Den.bigS0 {x : DWord} {u : UInt64} (hx : Den w x u) : Den w (bigS0W x) (bigSigma0 u) :=
  ((Den.rotrS hx 28 (by decide)).xor (Den.rotrS hx 34 (by decide))).xor (Den.rotrS hx 39 (by decide))

theorem Den.bigS1 {x : DWord} {u : UInt64} (hx : Den w x u) : Den w (bigS1W x) (bigSigma1 u) :=
  ((Den.rotrS hx 14 (by decide)).xor (Den.rotrS hx 18 (by decide))).xor (Den.rotrS hx 41 (by decide))

theorem Den.smallS0 {x : DWord} {u : UInt64} (hx : Den w x u) :
    Den w (smallS0W x) (smallSigma0 u) :=
  ((Den.rotrS hx 1 (by decide)).xor (Den.rotrS hx 8 (by decide))).xor (Den.shrS hx 7 (by decide))

theorem Den.smallS1 {x : DWord} {u : UInt64} (hx : Den w x u) :
    Den w (smallS1W x) (smallSigma1 u) :=
  ((Den.rotrS hx 19 (by decide)).xor (Den.rotrS hx 61 (by decide))).xor (Den.shrS hx 6 (by decide))

end

theorem chW_sound (e f g : DWord) (E F G : UInt64) :
    Sound (chW e f g) fun w z => Den w e E → Den w f F → Den w g G → Den w z (chF E F G) := by
  refine Sound.bind (Den.and (u := E) (v := F ^^^ G)) fun t => Sound.pure _ ?_
  intro w ht he hf hg
  rw [chF_eq]
  exact hg.xor (ht he (hf.xor hg))

theorem majW_sound (a b c : DWord) (A Bv C : UInt64) :
    Sound (majW a b c) fun w z => Den w a A → Den w b Bv → Den w c C → Den w z (majF A Bv C) := by
  refine Sound.bind (Den.and (u := A ^^^ Bv) (v := Bv ^^^ C)) fun t => Sound.pure _ ?_
  intro w ht ha hb hc
  rw [majF_eq]
  exact hb.xor (ht (ha.xor hb) (hb.xor hc))

/-- Every word of `s` denotes the matching word of `S`. -/
def Den8 (w : Nat → Bool) (s : Vector DWord 8) (S : Vector UInt64 8) : Prop :=
  ∀ (i : Nat) (h : i < 8), Den w s[i] S[i]

theorem roundW_sound (s : Vector DWord 8) (S : Vector UInt64 8) (k : UInt64) (wt : DWord) (W : UInt64) :
    Sound (roundW s k wt) fun w s' => Den8 w s S → Den w wt W → Den8 w s' (roundStep S k W) := by
  unfold roundW
  refine Sound.bind (Den.add (u := W) (v := k)) fun kw => ?_
  refine Sound.bind (Den.add (u := S[7]) (v := bigSigma1 S[4])) fun t1a => ?_
  refine Sound.bind (chW_sound s[4] s[5] s[6] S[4] S[5] S[6]) fun ch => ?_
  refine Sound.bind (Den.add (u := S[7] + bigSigma1 S[4]) (v := chF S[4] S[5] S[6])) fun t1b => ?_
  refine Sound.bind (Den.add (u := S[7] + bigSigma1 S[4] + chF S[4] S[5] S[6]) (v := W + k)) fun t1 => ?_
  refine Sound.bind (majW_sound s[0] s[1] s[2] S[0] S[1] S[2]) fun maj => ?_
  refine Sound.bind (Den.add (u := bigSigma0 S[0]) (v := majF S[0] S[1] S[2])) fun t2 => ?_
  refine Sound.bind (Den.add (u := S[7] + bigSigma1 S[4] + chF S[4] S[5] S[6] + k + W)
    (v := bigSigma0 S[0] + majF S[0] S[1] S[2])) fun a => ?_
  refine Sound.bind (Den.add (u := S[3]) (v := S[7] + bigSigma1 S[4] + chF S[4] S[5] S[6] + k + W))
    fun e => Sound.pure _ ?_
  intro w he ha ht2 hmaj ht1 ht1b hch ht1a hkw hs hW
  have h := fun i (hi : i < 8) => hs i hi
  have vt1a := ht1a (h 7 (by decide)) (Den.bigS1 (h 4 (by decide)))
  have vch := hch (h 4 (by decide)) (h 5 (by decide)) (h 6 (by decide))
  have vt1 := ht1 (ht1b vt1a vch) (hkw hW (Den.const w k))
  rw [UInt64.add_comm W k, ← UInt64.add_assoc] at vt1
  have vt2 := ht2 (Den.bigS0 (h 0 (by decide))) (hmaj (h 0 (by decide)) (h 1 (by decide)) (h 2 (by decide)))
  have va := ha vt1 vt2
  have ve := he (h 3 (by decide)) vt1
  intro i hi
  match i, hi with
  | 0, _ => exact va
  | 1, _ => exact h 0 (by decide)
  | 2, _ => exact h 1 (by decide)
  | 3, _ => exact h 2 (by decide)
  | 4, _ => exact ve
  | 5, _ => exact h 4 (by decide)
  | 6, _ => exact h 5 (by decide)
  | 7, _ => exact h 6 (by decide)

theorem roundsW_sound (hin : Vector DWord 8) (H : Vector UInt64 8) (ws : List DWord) (Ws : Nat → UInt64) :
    ∀ t, Sound (roundsW hin ws t) fun w s => Den8 w hin H → (∀ j, Den w (ws.getD j zeroD) (Ws j)) →
      Den8 w s (roundState H Ws t)
  | 0 => Sound.pure _ fun _ hh _ => hh
  | t + 1 => by
    refine Sound.bind (roundsW_sound hin H ws Ws t) fun s => ?_
    refine (roundW_sound s (roundState H Ws t) (shaK.getD t 0) (ws.getD t zeroD) (Ws t)).mono ?_
    intro w s' hs' hs hh hw
    exact hs' (hs hh hw) (hw t)

theorem getD_append_left {α : Type} {l r : List α} {j : Nat} {d : α} (h : j < l.length) :
    (l ++ r).getD j d = l.getD j d := by
  simp [List.getD_eq_getElem?_getD, List.getElem?_append_left h]

theorem getD_append_right {α : Type} {l r : List α} {j : Nat} {d : α} (h : l.length ≤ j) :
    (l ++ r).getD j d = r.getD (j - l.length) d := by
  simp [List.getD_eq_getElem?_getD, List.getElem?_append_right h]

theorem getD_of_length_le {α : Type} {l : List α} {j : Nat} {d : α} (h : l.length ≤ j) : l.getD j d = d := by
  simp [List.getD_eq_getElem?_getD, List.getElem?_eq_none h]

theorem schedPrefix_length (m : Vector UInt64 16) : ∀ n, (schedPrefix m n).length = 16 + n
  | 0 => by simp [schedPrefix]
  | n + 1 => by simp [schedPrefix, schedPrefix_length m n]; omega

theorem sched_sum_comm (a b c d : UInt64) : a + b + c + d = d + c + b + a := by
  apply UInt64.toBitVec_inj.mp
  simp only [UInt64.toBitVec_add]
  apply BitVec.eq_of_toNat_eq
  simp only [BitVec.toNat_add]
  omega

theorem schedW_sound (mw : Vector DWord 16) (M : Vector UInt64 16) :
    ∀ n, Sound (schedW mw n) fun w l => (∀ (j : Nat) (h : j < 16), Den w mw[j] M[j]) →
      l.length = 16 + n ∧ ∀ j, j < 16 + n → Den w (l.getD j zeroD) ((schedPrefix M n).getD j 0)
  | 0 => by
    refine Sound.pure _ fun w hm => ⟨by simp, fun j hj => ?_⟩
    have := hm j (by omega)
    simpa [schedPrefix, List.getD_eq_getElem?_getD, hj] using this
  | n + 1 => by
    refine Sound.bind (schedW_sound mw M n) fun ws => ?_
    refine Sound.bind (Den.add (u := (schedPrefix M n).getD n 0)
      (v := smallSigma0 ((schedPrefix M n).getD (n + 1) 0))) fun s1 => ?_
    refine Sound.bind (Den.add (u := (schedPrefix M n).getD n 0 +
      smallSigma0 ((schedPrefix M n).getD (n + 1) 0)) (v := (schedPrefix M n).getD (n + 9) 0)) fun s2 => ?_
    refine Sound.bind (Den.add (u := (schedPrefix M n).getD n 0 +
      smallSigma0 ((schedPrefix M n).getD (n + 1) 0) + (schedPrefix M n).getD (n + 9) 0)
      (v := smallSigma1 ((schedPrefix M n).getD (n + 14) 0))) fun s3 => Sound.pure _ ?_
    intro w hs3 hs2 hs1 hws hm
    obtain ⟨hlen, hden⟩ := hws hm
    have v3 := hs3 (hs2 (hs1 (hden _ (by omega)) (Den.smallS0 (hden _ (by omega))))
      (hden _ (by omega))) (Den.smallS1 (hden _ (by omega)))
    rw [sched_sum_comm] at v3
    have hlen' := schedPrefix_length M n
    refine ⟨by simp [hlen]; omega, fun j hj => ?_⟩
    simp only [schedPrefix]
    by_cases hj' : j < 16 + n
    · rw [getD_append_left (by omega), getD_append_left (by omega)]
      exact hden j hj'
    · have hj16 : j = 16 + n := by omega
      subst hj16
      rw [getD_append_right (by omega), getD_append_right (by omega)]
      simp only [hlen, hlen', Nat.sub_self]
      simpa using v3

theorem feedW_sound (hin v : Vector DWord 8) (H V : Vector UInt64 8) (i : Nat) :
    Sound (feedW hin v i) fun w l => Den8 w hin H → Den8 w v V →
      ∀ j, i ≤ j → (hj : j < 8) → Den w (l.getD (j - i) zeroD) (H[j] + V[j]) := by
  unfold feedW
  split
  · rename_i h
    refine Sound.bind (Den.add (u := H[i]) (v := V[i])) fun o => ?_
    refine Sound.bind (feedW_sound hin v H V (i + 1)) fun os => Sound.pure _ ?_
    intro w hos ho hh hv j hij hj
    by_cases hji : j = i
    · subst hji; simpa using ho (hh j h) (hv j h)
    · have hk : j - i = (j - (i + 1)) + 1 := by omega
      rw [hk, List.getD_cons_succ]
      exact hos hh hv j (by omega) hj
  · refine Sound.pure _ fun _ _ _ j hij hj => absurd hj (by omega)
termination_by 8 - i

theorem compressW_sound (hin : Vector DWord 8) (mw : Vector DWord 16) (H : Vector UInt64 8) (M : Vector UInt64 16) :
    Sound (compressW hin mw) fun w out => Den8 w hin H → (∀ (j : Nat) (h : j < 16), Den w mw[j] M[j]) →
      ∀ (i : Nat) (hi : i < 8), Den w (out.getD i zeroD) (sha512Compress H M)[i] := by
  unfold compressW
  refine Sound.bind (schedW_sound mw M 64) fun ws => ?_
  refine Sound.bind (roundsW_sound hin H ws (fun t => (scheduleList M).getD t 0) 80) fun v => ?_
  refine (feedW_sound hin v H (roundState H (fun t => (scheduleList M).getD t 0) 80) 0).mono ?_
  intro w out hout hv hws hh hm i hi
  obtain ⟨hlen, hden⟩ := hws hm
  have hall : ∀ j, Den w (ws.getD j zeroD) ((scheduleList M).getD j 0) := by
    intro j
    by_cases hj : j < 80
    · exact hden j (by omega)
    · have l2 : (scheduleList M).length = 80 := schedPrefix_length M 64
      rw [getD_of_length_le (by omega), getD_of_length_le (by omega)]
      exact Den.const w 0
  have := hout hh (hv hh hall) i (Nat.zero_le _) hi
  simpa [sha512Compress] using this

/-! ## The circuit's theorem -/

/-- **Soundness.** An assignment that satisfies `shaCircuit` and whose input wires hold `hin`
(word `i`, bit `j` at wire `32 i + j`) and `m` (at `256 + 32 i + j`) has output forms holding
`sha512Compress hin m`: output `32 i + j` is bit `j` of word `i`. -/
theorem sha512_xorand_sound (w : Nat → Bool) (hsat : Sat shaCircuit w) (hin : Vector UInt64 8)
    (m : Vector UInt64 16)
    (hH : ∀ (i : Nat) (_ : i < 8) (j : Nat) (_ : j < 64), w (64 * i + j) = hin[i].toBitVec.getLsbD j)
    (hM : ∀ (i : Nat) (_ : i < 16) (j : Nat) (_ : j < 64), w (512 + 64 * i + j) = m[i].toBitVec.getLsbD j) :
    ∀ (i : Nat) (_ : i < 8) (j : Nat) (_ : j < 64),
      (shaRun.val.getD i zeroD)[j].val w = (sha512Compress hin m)[i].toBitVec.getLsbD j := by
  have h := (compressW_sound hinW blockW hin m).circuit 1536 _ w ((Circuit.sat_norm shaRaw w).mp hsat)
  intro i hi j hj
  refine h (fun i hi j hj => ?_) (fun i hi j hj => ?_) i hi j hj
  · simpa [hinW, inputD] using hH i hi j hj
  · simpa [blockW, inputD, Nat.add_assoc] using hM i hi j hj


/-! ## Well-formedness: the rows can be evaluated in order -/

section Wf

theorem bigS0_below {k : Nat} {x : DWord} (h : DBelow k x) : DBelow k (bigS0W x) :=
  ((h.rotr 28).xor (h.rotr 34)).xor (h.rotr 39)
theorem bigS1_below {k : Nat} {x : DWord} (h : DBelow k x) : DBelow k (bigS1W x) :=
  ((h.rotr 14).xor (h.rotr 18)).xor (h.rotr 41)
theorem smallS0_below {k : Nat} {x : DWord} (h : DBelow k x) : DBelow k (smallS0W x) :=
  ((h.rotr 1).xor (h.rotr 8)).xor (h.shr 7)
theorem smallS1_below {k : Nat} {x : DWord} (h : DBelow k x) : DBelow k (smallS1W x) :=
  ((h.rotr 19).xor (h.rotr 61)).xor (h.shr 6)

theorem fresh_chW {e f g : DWord} {k : Nat} (he : DBelow k e) (hf : DBelow k f) (hg : DBelow k g) :
    Fresh (chW e f g) k fun n z => DBelow n z :=
  Fresh.bind (fresh_andD he (hf.xor hg)) fun _ n hkn ht =>
    Fresh.pure _ fun n' hn' => (hg.mono (by omega)).xor (ht.mono hn')

theorem fresh_majW {a b c : DWord} {k : Nat} (ha : DBelow k a) (hb : DBelow k b) (hc : DBelow k c) :
    Fresh (majW a b c) k fun n z => DBelow n z :=
  Fresh.bind (fresh_andD (ha.xor hb) (hb.xor hc)) fun _ n hkn ht =>
    Fresh.pure _ fun n' hn' => (hb.mono (by omega)).xor (ht.mono hn')

/-- Every word of `s` reads wires below `k`. -/
def Below8 (k : Nat) (s : Vector DWord 8) : Prop := ∀ (i : Nat) (h : i < 8), DBelow k s[i]

theorem Below8.mono {k k' : Nat} {s : Vector DWord 8} (h : Below8 k s) (hk : k ≤ k') : Below8 k' s :=
  fun i hi => (h i hi).mono hk

theorem fresh_roundW {s : Vector DWord 8} {k : Nat} (c : UInt64) {wt : DWord} (hs : Below8 k s)
    (hw : DBelow k wt) : Fresh (roundW s c wt) k fun n s' => Below8 n s' := by
  unfold roundW
  refine Fresh.bind (fresh_addD hw (DBelow.const _ c)) fun kw n0 h0 hkw => ?_
  have hs := hs.mono h0
  refine Fresh.bind (fresh_addD (hs 7 (by decide)) (bigS1_below (hs 4 (by decide)))) fun t1a n1 h1 ht1a => ?_
  refine Fresh.bind (fresh_chW ((hs 4 (by decide)).mono h1) ((hs 5 (by decide)).mono h1)
    ((hs 6 (by decide)).mono h1)) fun ch n2 h2 hch => ?_
  refine Fresh.bind (fresh_addD (ht1a.mono h2) hch) fun t1b n3 h3 ht1b => ?_
  refine Fresh.bind (fresh_addD ht1b (hkw.mono (by omega))) fun t1 n5 h5 ht1 => ?_
  refine Fresh.bind (fresh_majW ((hs 0 (by decide)).mono (by omega)) ((hs 1 (by decide)).mono (by omega))
    ((hs 2 (by decide)).mono (by omega))) fun maj n6 h6 hmaj => ?_
  refine Fresh.bind (fresh_addD (bigS0_below ((hs 0 (by decide)).mono (by omega))) hmaj) fun t2 n7 h7 ht2 => ?_
  refine Fresh.bind (fresh_addD ((ht1.mono h6).mono h7) ht2) fun a n8 h8 ha => ?_
  refine Fresh.bind (fresh_addD ((hs 3 (by decide)).mono (by omega)) (((ht1.mono h6).mono h7).mono h8))
    fun e n9 h9 he => Fresh.pure _ fun n hn => ?_
  intro i hi
  have hs' := hs.mono (show n0 ≤ n by omega)
  match i, hi with
  | 0, _ => exact (ha.mono h9).mono hn
  | 1, _ => exact hs' 0 (by decide)
  | 2, _ => exact hs' 1 (by decide)
  | 3, _ => exact hs' 2 (by decide)
  | 4, _ => exact he.mono hn
  | 5, _ => exact hs' 4 (by decide)
  | 6, _ => exact hs' 5 (by decide)
  | 7, _ => exact hs' 6 (by decide)

/-- Every entry of `l`, and the default, reads wires below `k`. -/
def ListBelow (k : Nat) (l : List DWord) : Prop := ∀ j, DBelow k (l.getD j zeroD)

theorem ListBelow.mono {k k' : Nat} {l : List DWord} (h : ListBelow k l) (hk : k ≤ k') : ListBelow k' l :=
  fun j => (h j).mono hk

theorem fresh_roundsW (hin : Vector DWord 8) (ws : List DWord) {k : Nat} (hh : Below8 k hin)
    (hw : ListBelow k ws) : ∀ t, Fresh (roundsW hin ws t) k fun n s => Below8 n s
  | 0 => Fresh.pure _ fun _ hn => hh.mono hn
  | t + 1 => Fresh.bind (fresh_roundsW hin ws hh hw t) fun _ _ hkn hs =>
      fresh_roundW _ hs ((hw _).mono hkn)

theorem ListBelow.snoc {k : Nat} {l : List DWord} {x : DWord} (hl : ListBelow k l) (hx : DBelow k x) :
    ListBelow k (l ++ [x]) := fun j => by
  by_cases hj : j < l.length
  · rw [getD_append_left hj]; exact hl j
  · rw [getD_append_right (by omega)]
    by_cases hj' : j - l.length = 0
    · rw [hj']; exact hx
    · rw [getD_of_length_le (by simp; omega)]; exact DBelow.const k 0

theorem fresh_schedW (m : Vector DWord 16) {k : Nat} (hm : ListBelow k m.toList) :
    ∀ n, Fresh (schedW m n) k fun n' l => ListBelow n' l
  | 0 => Fresh.pure _ fun _ hn => hm.mono hn
  | n + 1 => by
    refine Fresh.bind (fresh_schedW m hm n) fun ws _ _ hws => ?_
    refine Fresh.bind (fresh_addD (hws _) (smallS0_below (hws _))) fun s1 n2 h2 hs1 => ?_
    refine Fresh.bind (fresh_addD hs1 ((hws _).mono h2)) fun s2 n3 h3 hs2 => ?_
    refine Fresh.bind (fresh_addD hs2 (smallS1_below (((hws _).mono h2).mono h3))) fun s3 n4 h4 hs3 => ?_
    exact Fresh.pure _ fun n5 h5 => ((((hws.mono h2).mono h3).mono h4).snoc hs3).mono h5

theorem fresh_feedW (hin v : Vector DWord 8) {k : Nat} (hh : Below8 k hin) (hv : Below8 k v) (i : Nat) :
    Fresh (feedW hin v i) k fun n l => ListBelow n l := by
  unfold feedW
  split
  · rename_i h
    refine Fresh.bind (fresh_addD (hh i h) (hv i h)) fun o n1 h1 ho => ?_
    refine Fresh.bind (fresh_feedW hin v (hh.mono h1) (hv.mono h1) (i + 1)) fun os n2 h2 hos => ?_
    refine Fresh.pure _ fun n3 h3 j => ?_
    cases j with
    | zero => exact (ho.mono h2).mono h3
    | succ j => simpa using (hos j).mono h3
  · exact Fresh.pure _ fun _ _ j => by simp only [List.getD_nil]; exact DBelow.const _ 0
termination_by 8 - i

theorem fresh_compressW (hin : Vector DWord 8) (m : Vector DWord 16) {k : Nat} (hh : Below8 k hin)
    (hm : ListBelow k m.toList) : Fresh (compressW hin m) k fun n l => ListBelow n l := by
  unfold compressW
  exact Fresh.bind (fresh_schedW m hm 64) fun ws n1 h1 hws =>
    Fresh.bind (fresh_roundsW hin ws (hh.mono h1) hws 80) fun v n2 h2 hv =>
      fresh_feedW hin v ((hh.mono h1).mono h2) hv 0

/-- `shaRaw` is well-formed: its rows can be evaluated in order. -/
theorem shaRaw_wf : shaRaw.Wf = true := by
  refine Fresh.wf (fresh_compressW hinW blockW (k := 1536) (fun i hi => ?_) (fun j => ?_)) _
  · simp only [hinW, Vector.getElem_ofFn]; exact DBelow.input (by omega)
  · simp only [List.getD_eq_getElem?_getD]
    cases hg : blockW.toList[j]? with
    | none => exact DBelow.const _ 0
    | some x =>
      have hj : j < 16 := by
        have := (List.getElem?_eq_some_iff.mp hg).1; simpa using this
      have : x = blockW[j] := by
        rw [Vector.getElem?_toList] at hg; simp [hj] at hg; exact hg.symm
      subst this
      simp only [blockW, Vector.getElem_ofFn]; exact DBelow.input (by omega)

/-- `shaCircuit` is well-formed. -/
theorem shaCircuit_wf : shaCircuit.Wf = true := Circuit.wf_norm shaRaw_wf

end Wf

/-! ## What the engines compute -/

/-- The input bits of `shaCircuit` for `hin` and `m`: wire `32 i + j` is bit `j` of `hin[i]`,
wire `256 + 32 i + j` bit `j` of `m[i]`. -/
def shaInput (hin : Vector UInt64 8) (m : Vector UInt64 16) (k : Nat) : Bool :=
  if h : k < 512 then hin[k / 64].toBitVec.getLsbD (k % 64)
  else if h' : k < 1536 then m[(k - 512) / 64].toBitVec.getLsbD ((k - 512) % 64) else false

/-- **The emitted circuit computes the SHA-256 compression.** Evaluating the rows of
`shaCircuit` in order (what `pqtlsn-mpc` does with `sha256_compress.xorand`) from the bits of
`hin` and `m`, output `32 i + j` is bit `j` of word `i` of `sha512Compress hin m`. -/
theorem sha512_circuit_eval (hin : Vector UInt64 8) (m : Vector UInt64 16) :
    ∀ (i : Nat) (_ : i < 8) (j : Nat) (_ : j < 64),
      (shaCircuit.outputs.getD (64 * i + j) (Lin.const false)).val (shaCircuit.eval (shaInput hin m)) =
        (sha512Compress hin m)[i].toBitVec.getLsbD j := by
  intro i hi j hj
  rw [shaCircuit, Circuit.output_norm, Circuit.eval_norm]
  have hin' : shaRaw.inputs = 1536 := rfl
  have h := sha512_xorand_sound _ ((Circuit.sat_norm shaRaw _).mpr (shaRaw.eval_sat shaRaw_wf (shaInput hin m))) hin m
    (fun i hi j hj => by
      rw [shaRaw.eval_input shaRaw_wf _ _ (by rw [hin']; omega)]
      have e1 : (64 * i + j) / 64 = i := by omega
      have e2 : (64 * i + j) % 64 = j := by omega
      simp [shaInput, show 64 * i + j < 512 by omega, e1, e2])
    (fun i hi j hj => by
      rw [shaRaw.eval_input shaRaw_wf _ _ (by rw [hin']; omega)]
      have e1 : (512 + 64 * i + j - 512) / 64 = i := by omega
      have e2 : (512 + 64 * i + j - 512) % 64 = j := by omega
      simp [shaInput, show ¬ 512 + 64 * i + j < 512 by omega, show 512 + 64 * i + j < 1536 by omega, e1, e2])
    i hi j hj
  rw [← h]
  exact congrArg (Lin.val _) (flatMap_getD_vec shaRun.val zeroD (fun j hj => by simp [zeroD, constD]) i j hj)

end PqTlsn.Circuit.Sha512
