import PqTlsn.Circuit.XorAnd
import PqTlsn.Spec.Sha256

/-! # `PqTlsn.Circuit.Sha256` — the SHA-256 compression as AND constraints over `GF(2)`

`compressW` builds FIPS 180-4 §6.2.2 on words of forms (`PqTlsn.Circuit.XorAnd`): the input wires
are `H_in` (word `i`, bit `j` at wire `32 i + j`) and the block (word `i`, bit `j` at
`256 + 32 i + j`); `Σ0, Σ1, σ0, σ1` are forms; `Ch` and `Maj` are one AND row per bit, by

    Ch(e, f, g) = g + e (f + g)        Maj(a, b, c) = b + (a + b)(b + c)

and every addition modulo `2^32` is `addW` (32 rows, no committed carry).

`sha256_xorand_sound`: if an assignment satisfies `shaCircuit` and its input wires hold `hin`
and `m`, its output forms hold `PqTlsn.Spec.Sha256.sha256Compress hin m`, the specification
that `PqTlsn.Spec.Sha256.Sound.sha256Compress_sound` proves the `F_p` descriptor against. Any
assignment of the input wires holds some `hin` and `m` (`Denotes.input`), so a satisfying
assignment certifies a block that compresses its `H_in` to its outputs. -/

namespace PqTlsn.Circuit.Sha256

open PqTlsn.Circuit.XorAnd
open PqTlsn.Spec.Sha256 (rotr bigSigma0 bigSigma1 smallSigma0 smallSigma1 chF majF shaK
  schedPrefix scheduleList roundStep roundState sha256Compress shaH0 abcBlock)

set_option autoImplicit false

/-! ## The circuit -/

def zeroW : Word := constW 0

def bigS0W (x : Word) : Word := xorW (xorW (rotrW x 2) (rotrW x 13)) (rotrW x 22)
def bigS1W (x : Word) : Word := xorW (xorW (rotrW x 6) (rotrW x 11)) (rotrW x 25)
def smallS0W (x : Word) : Word := xorW (xorW (rotrW x 7) (rotrW x 18)) (shrW x 3)
def smallS1W (x : Word) : Word := xorW (xorW (rotrW x 17) (rotrW x 19)) (shrW x 10)

def chW (e f g : Word) : B Word := do
  let t ← andW e (xorW f g)
  pure (xorW g t)

def majW (a b c : Word) : B Word := do
  let t ← andW (xorW a b) (xorW b c)
  pure (xorW b t)

/-- `W_0 .. W_(15 + n)`, as `schedPrefix`, summing `W_(t-16) + σ0(W_(t-15)) + W_(t-7) + σ1(W_(t-2))`
oldest first, so that public (padding) words combine before secret ones. -/
def schedW (m : Vector Word 16) : Nat → B (List Word)
  | 0 => pure m.toList
  | n + 1 => do
    let ws ← schedW m n
    let s1 ← addW (ws.getD n zeroW) (smallS0W (ws.getD (n + 1) zeroW))
    let s2 ← addW s1 (ws.getD (n + 9) zeroW)
    let s3 ← addW s2 (smallS1W (ws.getD (n + 14) zeroW))
    pure (ws ++ [s3])

/-- One round, as `roundStep`, with `T1 = (h + Σ1(e) + Ch(e, f, g)) + (W_t + K_t)`: when `W_t` is
public (padding) the sum `W_t + K_t` is public and costs nothing. -/
def roundW (s : Vector Word 8) (k : UInt32) (wt : Word) : B (Vector Word 8) := do
  let kw ← addW wt (constW k)
  let t1a ← addW s[7] (bigS1W s[4])
  let ch ← chW s[4] s[5] s[6]
  let t1b ← addW t1a ch
  let t1 ← addW t1b kw
  let maj ← majW s[0] s[1] s[2]
  let t2 ← addW (bigS0W s[0]) maj
  let a ← addW t1 t2
  let e ← addW s[3] t1
  pure #v[a, s[0], s[1], s[2], e, s[4], s[5], s[6]]

/-- The working variables entering round `t`, as `roundState`. -/
def roundsW (hin : Vector Word 8) (ws : List Word) : Nat → B (Vector Word 8)
  | 0 => pure hin
  | t + 1 => do
    let s ← roundsW hin ws t
    roundW s (UInt32.ofNat (shaK.getD t 0)) (ws.getD t zeroW)

/-- `H_out[i] = H_in[i] + v[i]` for `i < 8`, the result listing `H_out[i] .. H_out[7]`. -/
def feedW (hin v : Vector Word 8) (i : Nat) : B (List Word) :=
  if h : i < 8 then do
    let o ← addW hin[i] v[i]
    let os ← feedW hin v (i + 1)
    pure (o :: os)
  else pure []
termination_by 8 - i

def compressW (hin : Vector Word 8) (m : Vector Word 16) : B (List Word) := do
  let ws ← schedW m 48
  let v ← roundsW hin ws 64
  feedW hin v 0

def hinW : Vector Word 8 := Vector.ofFn fun i => inputW (32 * i.val)
def blockW : Vector Word 16 := Vector.ofFn fun i => inputW (256 + 32 * i.val)

/-- The builder's run from the 768 input wires. -/
def shaRun : Out (List Word) := (compressW hinW blockW).run 768

/-- The builder's circuit: 768 inputs, the rows of `shaRun`, and its 256 output forms (word `i`,
bit `j` at position `32 i + j`). -/
def shaRaw : Circuit :=
  circuit 768 (compressW hinW blockW) fun out => out.flatMap fun x => x.toList

/-- The emitted circuit: `shaRaw` with every form normalised. -/
def shaCircuit : Circuit := shaRaw.norm

/-! ## Bit lemmas for the specification's word functions -/

theorem rotr_bit (u : UInt32) (r : Nat) (h : r < 32) (i : Nat) (hi : i < 32) :
    (rotr u (UInt32.ofNat r)).toBitVec.getLsbD i = u.toBitVec.getLsbD ((i + r) % 32) := by
  unfold rotr
  have e1 : ((UInt32.ofNat r).toBitVec % 32).toNat = r := by
    simp [BitVec.toNat_umod]; omega
  have e2 : ((32 - UInt32.ofNat r).toBitVec % 32).toNat = (32 - r) % 32 := by
    simp [BitVec.toNat_umod, BitVec.toNat_sub]; omega
  rw [UInt32.toBitVec_or, UInt32.toBitVec_shiftRight, UInt32.toBitVec_shiftLeft, BitVec.getLsbD_or,
    BitVec.ushiftRight_eq', BitVec.shiftLeft_eq', e1, e2, BitVec.getLsbD_ushiftRight,
    BitVec.getLsbD_shiftLeft]
  by_cases hc : i + r < 32
  · rw [Nat.mod_eq_of_lt hc, Nat.add_comm r i]
    by_cases h0 : r = 0
    · subst h0; simp [hi]
    · have : i < (32 - r) % 32 := by omega
      simp [this]
  · rw [BitVec.getLsbD_of_ge _ (r + i) (by omega)]
    have : (i + r) % 32 = i - (32 - r) % 32 := by omega
    have : ¬ i < (32 - r) % 32 := by omega
    simp_all

theorem shr_bit (u : UInt32) (r : Nat) (h : r < 32) (i : Nat) :
    (u >>> UInt32.ofNat r).toBitVec.getLsbD i = u.toBitVec.getLsbD (r + i) := by
  have e1 : ((UInt32.ofNat r).toBitVec % 32).toNat = r := by
    simp [BitVec.toNat_umod]; omega
  rw [UInt32.toBitVec_shiftRight, BitVec.ushiftRight_eq', e1, BitVec.getLsbD_ushiftRight]

theorem chF_eq (e f g : UInt32) : chF e f g = g ^^^ (e &&& (f ^^^ g)) := by
  unfold chF; apply UInt32.toBitVec_inj.mp; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt32.toBitVec_xor, UInt32.toBitVec_and, UInt32.toBitVec_not, BitVec.getLsbD_xor,
    BitVec.getLsbD_and, BitVec.getLsbD_not, hi, decide_true, Bool.true_and]
  cases e.toBitVec.getLsbD i <;> cases f.toBitVec.getLsbD i <;> cases g.toBitVec.getLsbD i <;> rfl

theorem majF_eq (a b c : UInt32) : majF a b c = b ^^^ ((a ^^^ b) &&& (b ^^^ c)) := by
  unfold majF; apply UInt32.toBitVec_inj.mp; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt32.toBitVec_xor, UInt32.toBitVec_and, BitVec.getLsbD_xor, BitVec.getLsbD_and]
  cases a.toBitVec.getLsbD i <;> cases b.toBitVec.getLsbD i <;> cases c.toBitVec.getLsbD i <;> rfl

/-! ## Soundness of the word functions -/

section
variable {w : Nat → Bool}

theorem Denotes.rotrS {x : Word} {u : UInt32} (hx : Denotes w x u) (r : Nat) (h : r < 32) :
    Denotes w (rotrW x r) (rotr u (UInt32.ofNat r)) := by
  intro i hi
  simp only [rotrW, Vector.getElem_ofFn]
  rw [hx _ (Nat.mod_lt _ (by decide)), rotr_bit u r h i hi]

theorem Denotes.shrS {x : Word} {u : UInt32} (hx : Denotes w x u) (r : Nat) (h : r < 32) :
    Denotes w (shrW x r) (u >>> UInt32.ofNat r) := by
  intro i hi
  simp only [shrW, Vector.getElem_ofFn]
  rw [shr_bit u r h i]
  split
  · rw [hx _ (by omega), Nat.add_comm]
  · rw [Lin.val_const, BitVec.getLsbD_of_ge _ _ (by omega)]

theorem Denotes.bigS0 {x : Word} {u : UInt32} (hx : Denotes w x u) : Denotes w (bigS0W x) (bigSigma0 u) :=
  ((Denotes.rotrS hx 2 (by decide)).xor (Denotes.rotrS hx 13 (by decide))).xor (Denotes.rotrS hx 22 (by decide))

theorem Denotes.bigS1 {x : Word} {u : UInt32} (hx : Denotes w x u) : Denotes w (bigS1W x) (bigSigma1 u) :=
  ((Denotes.rotrS hx 6 (by decide)).xor (Denotes.rotrS hx 11 (by decide))).xor (Denotes.rotrS hx 25 (by decide))

theorem Denotes.smallS0 {x : Word} {u : UInt32} (hx : Denotes w x u) :
    Denotes w (smallS0W x) (smallSigma0 u) :=
  ((Denotes.rotrS hx 7 (by decide)).xor (Denotes.rotrS hx 18 (by decide))).xor (Denotes.shrS hx 3 (by decide))

theorem Denotes.smallS1 {x : Word} {u : UInt32} (hx : Denotes w x u) :
    Denotes w (smallS1W x) (smallSigma1 u) :=
  ((Denotes.rotrS hx 17 (by decide)).xor (Denotes.rotrS hx 19 (by decide))).xor (Denotes.shrS hx 10 (by decide))

end

theorem chW_sound (e f g : Word) (E F G : UInt32) :
    Sound (chW e f g) fun w z => Denotes w e E → Denotes w f F → Denotes w g G → Denotes w z (chF E F G) := by
  refine Sound.bind (Denotes.and (u := E) (v := F ^^^ G)) fun t => Sound.pure _ ?_
  intro w ht he hf hg
  rw [chF_eq]
  exact hg.xor (ht he (hf.xor hg))

theorem majW_sound (a b c : Word) (A Bv C : UInt32) :
    Sound (majW a b c) fun w z => Denotes w a A → Denotes w b Bv → Denotes w c C → Denotes w z (majF A Bv C) := by
  refine Sound.bind (Denotes.and (u := A ^^^ Bv) (v := Bv ^^^ C)) fun t => Sound.pure _ ?_
  intro w ht ha hb hc
  rw [majF_eq]
  exact hb.xor (ht (ha.xor hb) (hb.xor hc))

/-- Every word of `s` denotes the matching word of `S`. -/
def Denotes8 (w : Nat → Bool) (s : Vector Word 8) (S : Vector UInt32 8) : Prop :=
  ∀ (i : Nat) (h : i < 8), Denotes w s[i] S[i]

theorem roundW_sound (s : Vector Word 8) (S : Vector UInt32 8) (k : UInt32) (wt : Word) (W : UInt32) :
    Sound (roundW s k wt) fun w s' => Denotes8 w s S → Denotes w wt W → Denotes8 w s' (roundStep S k W) := by
  unfold roundW
  refine Sound.bind (Denotes.add (u := W) (v := k)) fun kw => ?_
  refine Sound.bind (Denotes.add (u := S[7]) (v := bigSigma1 S[4])) fun t1a => ?_
  refine Sound.bind (chW_sound s[4] s[5] s[6] S[4] S[5] S[6]) fun ch => ?_
  refine Sound.bind (Denotes.add (u := S[7] + bigSigma1 S[4]) (v := chF S[4] S[5] S[6])) fun t1b => ?_
  refine Sound.bind (Denotes.add (u := S[7] + bigSigma1 S[4] + chF S[4] S[5] S[6]) (v := W + k)) fun t1 => ?_
  refine Sound.bind (majW_sound s[0] s[1] s[2] S[0] S[1] S[2]) fun maj => ?_
  refine Sound.bind (Denotes.add (u := bigSigma0 S[0]) (v := majF S[0] S[1] S[2])) fun t2 => ?_
  refine Sound.bind (Denotes.add (u := S[7] + bigSigma1 S[4] + chF S[4] S[5] S[6] + k + W)
    (v := bigSigma0 S[0] + majF S[0] S[1] S[2])) fun a => ?_
  refine Sound.bind (Denotes.add (u := S[3]) (v := S[7] + bigSigma1 S[4] + chF S[4] S[5] S[6] + k + W))
    fun e => Sound.pure _ ?_
  intro w he ha ht2 hmaj ht1 ht1b hch ht1a hkw hs hW
  have h := fun i (hi : i < 8) => hs i hi
  have vt1a := ht1a (h 7 (by decide)) (Denotes.bigS1 (h 4 (by decide)))
  have vch := hch (h 4 (by decide)) (h 5 (by decide)) (h 6 (by decide))
  have vt1 := ht1 (ht1b vt1a vch) (hkw hW (Denotes.const w k))
  rw [UInt32.add_comm W k, ← UInt32.add_assoc] at vt1
  have vt2 := ht2 (Denotes.bigS0 (h 0 (by decide))) (hmaj (h 0 (by decide)) (h 1 (by decide)) (h 2 (by decide)))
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

theorem roundsW_sound (hin : Vector Word 8) (H : Vector UInt32 8) (ws : List Word) (Ws : Nat → UInt32) :
    ∀ t, Sound (roundsW hin ws t) fun w s => Denotes8 w hin H → (∀ j, Denotes w (ws.getD j zeroW) (Ws j)) →
      Denotes8 w s (roundState H Ws t)
  | 0 => Sound.pure _ fun _ hh _ => hh
  | t + 1 => by
    refine Sound.bind (roundsW_sound hin H ws Ws t) fun s => ?_
    refine (roundW_sound s (roundState H Ws t) (UInt32.ofNat (shaK.getD t 0)) (ws.getD t zeroW) (Ws t)).mono ?_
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

theorem schedPrefix_length (m : Vector UInt32 16) : ∀ n, (schedPrefix m n).length = 16 + n
  | 0 => by simp [schedPrefix]
  | n + 1 => by simp [schedPrefix, schedPrefix_length m n]; omega

theorem sched_sum_comm (a b c d : UInt32) : a + b + c + d = d + c + b + a := by
  apply UInt32.toBitVec_inj.mp
  simp only [UInt32.toBitVec_add]
  apply BitVec.eq_of_toNat_eq
  simp only [BitVec.toNat_add]
  omega

theorem schedW_sound (mw : Vector Word 16) (M : Vector UInt32 16) :
    ∀ n, Sound (schedW mw n) fun w l => (∀ (j : Nat) (h : j < 16), Denotes w mw[j] M[j]) →
      l.length = 16 + n ∧ ∀ j, j < 16 + n → Denotes w (l.getD j zeroW) ((schedPrefix M n).getD j 0)
  | 0 => by
    refine Sound.pure _ fun w hm => ⟨by simp, fun j hj => ?_⟩
    have := hm j (by omega)
    simpa [schedPrefix, List.getD_eq_getElem?_getD, hj] using this
  | n + 1 => by
    refine Sound.bind (schedW_sound mw M n) fun ws => ?_
    refine Sound.bind (Denotes.add (u := (schedPrefix M n).getD n 0)
      (v := smallSigma0 ((schedPrefix M n).getD (n + 1) 0))) fun s1 => ?_
    refine Sound.bind (Denotes.add (u := (schedPrefix M n).getD n 0 +
      smallSigma0 ((schedPrefix M n).getD (n + 1) 0)) (v := (schedPrefix M n).getD (n + 9) 0)) fun s2 => ?_
    refine Sound.bind (Denotes.add (u := (schedPrefix M n).getD n 0 +
      smallSigma0 ((schedPrefix M n).getD (n + 1) 0) + (schedPrefix M n).getD (n + 9) 0)
      (v := smallSigma1 ((schedPrefix M n).getD (n + 14) 0))) fun s3 => Sound.pure _ ?_
    intro w hs3 hs2 hs1 hws hm
    obtain ⟨hlen, hden⟩ := hws hm
    have v3 := hs3 (hs2 (hs1 (hden _ (by omega)) (Denotes.smallS0 (hden _ (by omega))))
      (hden _ (by omega))) (Denotes.smallS1 (hden _ (by omega)))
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

theorem feedW_sound (hin v : Vector Word 8) (H V : Vector UInt32 8) (i : Nat) :
    Sound (feedW hin v i) fun w l => Denotes8 w hin H → Denotes8 w v V →
      ∀ j, i ≤ j → (hj : j < 8) → Denotes w (l.getD (j - i) zeroW) (H[j] + V[j]) := by
  unfold feedW
  split
  · rename_i h
    refine Sound.bind (Denotes.add (u := H[i]) (v := V[i])) fun o => ?_
    refine Sound.bind (feedW_sound hin v H V (i + 1)) fun os => Sound.pure _ ?_
    intro w hos ho hh hv j hij hj
    by_cases hji : j = i
    · subst hji; simpa using ho (hh j h) (hv j h)
    · have hk : j - i = (j - (i + 1)) + 1 := by omega
      rw [hk, List.getD_cons_succ]
      exact hos hh hv j (by omega) hj
  · refine Sound.pure _ fun _ _ _ j hij hj => absurd hj (by omega)
termination_by 8 - i

theorem compressW_sound (hin : Vector Word 8) (mw : Vector Word 16) (H : Vector UInt32 8) (M : Vector UInt32 16) :
    Sound (compressW hin mw) fun w out => Denotes8 w hin H → (∀ (j : Nat) (h : j < 16), Denotes w mw[j] M[j]) →
      ∀ (i : Nat) (hi : i < 8), Denotes w (out.getD i zeroW) (sha256Compress H M)[i] := by
  unfold compressW
  refine Sound.bind (schedW_sound mw M 48) fun ws => ?_
  refine Sound.bind (roundsW_sound hin H ws (fun t => (scheduleList M).getD t 0) 64) fun v => ?_
  refine (feedW_sound hin v H (roundState H (fun t => (scheduleList M).getD t 0) 64) 0).mono ?_
  intro w out hout hv hws hh hm i hi
  obtain ⟨hlen, hden⟩ := hws hm
  have hall : ∀ j, Denotes w (ws.getD j zeroW) ((scheduleList M).getD j 0) := by
    intro j
    by_cases hj : j < 64
    · exact hden j (by omega)
    · have l2 : (scheduleList M).length = 64 := schedPrefix_length M 48
      rw [getD_of_length_le (by omega), getD_of_length_le (by omega)]
      exact Denotes.const w 0
  have := hout hh (hv hh hall) i (Nat.zero_le _) hi
  simpa [sha256Compress] using this

/-! ## The circuit's theorem -/

/-- **Soundness.** An assignment that satisfies `shaCircuit` and whose input wires hold `hin`
(word `i`, bit `j` at wire `32 i + j`) and `m` (at `256 + 32 i + j`) has output forms holding
`sha256Compress hin m`: output `32 i + j` is bit `j` of word `i`. -/
theorem sha256_xorand_sound (w : Nat → Bool) (hsat : Sat shaCircuit w) (hin : Vector UInt32 8)
    (m : Vector UInt32 16)
    (hH : ∀ (i : Nat) (_ : i < 8) (j : Nat) (_ : j < 32), w (32 * i + j) = hin[i].toBitVec.getLsbD j)
    (hM : ∀ (i : Nat) (_ : i < 16) (j : Nat) (_ : j < 32), w (256 + 32 * i + j) = m[i].toBitVec.getLsbD j) :
    ∀ (i : Nat) (_ : i < 8) (j : Nat) (_ : j < 32),
      (shaRun.val.getD i zeroW)[j].val w = (sha256Compress hin m)[i].toBitVec.getLsbD j := by
  have h := (compressW_sound hinW blockW hin m).circuit 768 _ w ((Circuit.sat_norm shaRaw w).mp hsat)
  intro i hi j hj
  refine h (fun i hi j hj => ?_) (fun i hi j hj => ?_) i hi j hj
  · simpa [hinW, inputW] using hH i hi j hj
  · simpa [blockW, inputW, Nat.add_assoc] using hM i hi j hj


/-! ## Well-formedness: the rows can be evaluated in order -/

section Wf

theorem bigS0_below {k : Nat} {x : Word} (h : WordBelow k x) : WordBelow k (bigS0W x) :=
  ((h.rotr 2).xor (h.rotr 13)).xor (h.rotr 22)
theorem bigS1_below {k : Nat} {x : Word} (h : WordBelow k x) : WordBelow k (bigS1W x) :=
  ((h.rotr 6).xor (h.rotr 11)).xor (h.rotr 25)
theorem smallS0_below {k : Nat} {x : Word} (h : WordBelow k x) : WordBelow k (smallS0W x) :=
  ((h.rotr 7).xor (h.rotr 18)).xor (h.shr 3)
theorem smallS1_below {k : Nat} {x : Word} (h : WordBelow k x) : WordBelow k (smallS1W x) :=
  ((h.rotr 17).xor (h.rotr 19)).xor (h.shr 10)

theorem fresh_chW {e f g : Word} {k : Nat} (he : WordBelow k e) (hf : WordBelow k f) (hg : WordBelow k g) :
    Fresh (chW e f g) k fun n z => WordBelow n z :=
  Fresh.bind (fresh_andW he (hf.xor hg)) fun _ n hkn ht =>
    Fresh.pure _ fun n' hn' => (hg.mono (by omega)).xor (ht.mono hn')

theorem fresh_majW {a b c : Word} {k : Nat} (ha : WordBelow k a) (hb : WordBelow k b) (hc : WordBelow k c) :
    Fresh (majW a b c) k fun n z => WordBelow n z :=
  Fresh.bind (fresh_andW (ha.xor hb) (hb.xor hc)) fun _ n hkn ht =>
    Fresh.pure _ fun n' hn' => (hb.mono (by omega)).xor (ht.mono hn')

/-- Every word of `s` reads wires below `k`. -/
def Below8 (k : Nat) (s : Vector Word 8) : Prop := ∀ (i : Nat) (h : i < 8), WordBelow k s[i]

theorem Below8.mono {k k' : Nat} {s : Vector Word 8} (h : Below8 k s) (hk : k ≤ k') : Below8 k' s :=
  fun i hi => (h i hi).mono hk

theorem fresh_roundW {s : Vector Word 8} {k : Nat} (c : UInt32) {wt : Word} (hs : Below8 k s)
    (hw : WordBelow k wt) : Fresh (roundW s c wt) k fun n s' => Below8 n s' := by
  unfold roundW
  refine Fresh.bind (fresh_addW hw (WordBelow.const _ c)) fun kw n0 h0 hkw => ?_
  have hs := hs.mono h0
  refine Fresh.bind (fresh_addW (hs 7 (by decide)) (bigS1_below (hs 4 (by decide)))) fun t1a n1 h1 ht1a => ?_
  refine Fresh.bind (fresh_chW ((hs 4 (by decide)).mono h1) ((hs 5 (by decide)).mono h1)
    ((hs 6 (by decide)).mono h1)) fun ch n2 h2 hch => ?_
  refine Fresh.bind (fresh_addW (ht1a.mono h2) hch) fun t1b n3 h3 ht1b => ?_
  refine Fresh.bind (fresh_addW ht1b (hkw.mono (by omega))) fun t1 n5 h5 ht1 => ?_
  refine Fresh.bind (fresh_majW ((hs 0 (by decide)).mono (by omega)) ((hs 1 (by decide)).mono (by omega))
    ((hs 2 (by decide)).mono (by omega))) fun maj n6 h6 hmaj => ?_
  refine Fresh.bind (fresh_addW (bigS0_below ((hs 0 (by decide)).mono (by omega))) hmaj) fun t2 n7 h7 ht2 => ?_
  refine Fresh.bind (fresh_addW ((ht1.mono h6).mono h7) ht2) fun a n8 h8 ha => ?_
  refine Fresh.bind (fresh_addW ((hs 3 (by decide)).mono (by omega)) (((ht1.mono h6).mono h7).mono h8))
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
def ListBelow (k : Nat) (l : List Word) : Prop := ∀ j, WordBelow k (l.getD j zeroW)

theorem ListBelow.mono {k k' : Nat} {l : List Word} (h : ListBelow k l) (hk : k ≤ k') : ListBelow k' l :=
  fun j => (h j).mono hk

theorem fresh_roundsW (hin : Vector Word 8) (ws : List Word) {k : Nat} (hh : Below8 k hin)
    (hw : ListBelow k ws) : ∀ t, Fresh (roundsW hin ws t) k fun n s => Below8 n s
  | 0 => Fresh.pure _ fun _ hn => hh.mono hn
  | t + 1 => Fresh.bind (fresh_roundsW hin ws hh hw t) fun _ _ hkn hs =>
      fresh_roundW _ hs ((hw _).mono hkn)

theorem ListBelow.snoc {k : Nat} {l : List Word} {x : Word} (hl : ListBelow k l) (hx : WordBelow k x) :
    ListBelow k (l ++ [x]) := fun j => by
  by_cases hj : j < l.length
  · rw [getD_append_left hj]; exact hl j
  · rw [getD_append_right (by omega)]
    by_cases hj' : j - l.length = 0
    · rw [hj']; exact hx
    · rw [getD_of_length_le (by simp; omega)]; exact WordBelow.const k 0

theorem fresh_schedW (m : Vector Word 16) {k : Nat} (hm : ListBelow k m.toList) :
    ∀ n, Fresh (schedW m n) k fun n' l => ListBelow n' l
  | 0 => Fresh.pure _ fun _ hn => hm.mono hn
  | n + 1 => by
    refine Fresh.bind (fresh_schedW m hm n) fun ws _ _ hws => ?_
    refine Fresh.bind (fresh_addW (hws _) (smallS0_below (hws _))) fun s1 n2 h2 hs1 => ?_
    refine Fresh.bind (fresh_addW hs1 ((hws _).mono h2)) fun s2 n3 h3 hs2 => ?_
    refine Fresh.bind (fresh_addW hs2 (smallS1_below (((hws _).mono h2).mono h3))) fun s3 n4 h4 hs3 => ?_
    exact Fresh.pure _ fun n5 h5 => ((((hws.mono h2).mono h3).mono h4).snoc hs3).mono h5

theorem fresh_feedW (hin v : Vector Word 8) {k : Nat} (hh : Below8 k hin) (hv : Below8 k v) (i : Nat) :
    Fresh (feedW hin v i) k fun n l => ListBelow n l := by
  unfold feedW
  split
  · rename_i h
    refine Fresh.bind (fresh_addW (hh i h) (hv i h)) fun o n1 h1 ho => ?_
    refine Fresh.bind (fresh_feedW hin v (hh.mono h1) (hv.mono h1) (i + 1)) fun os n2 h2 hos => ?_
    refine Fresh.pure _ fun n3 h3 j => ?_
    cases j with
    | zero => exact (ho.mono h2).mono h3
    | succ j => simpa using (hos j).mono h3
  · exact Fresh.pure _ fun _ _ j => by simp only [List.getD_nil]; exact WordBelow.const _ 0
termination_by 8 - i

theorem fresh_compressW (hin : Vector Word 8) (m : Vector Word 16) {k : Nat} (hh : Below8 k hin)
    (hm : ListBelow k m.toList) : Fresh (compressW hin m) k fun n l => ListBelow n l := by
  unfold compressW
  exact Fresh.bind (fresh_schedW m hm 48) fun ws n1 h1 hws =>
    Fresh.bind (fresh_roundsW hin ws (hh.mono h1) hws 64) fun v n2 h2 hv =>
      fresh_feedW hin v ((hh.mono h1).mono h2) hv 0

/-- `shaRaw` is well-formed: its rows can be evaluated in order. -/
theorem shaRaw_wf : shaRaw.Wf = true := by
  refine Fresh.wf (fresh_compressW hinW blockW (k := 768) (fun i hi => ?_) (fun j => ?_)) _
  · simp only [hinW, Vector.getElem_ofFn]; exact WordBelow.input (by omega)
  · simp only [List.getD_eq_getElem?_getD]
    cases hg : blockW.toList[j]? with
    | none => exact WordBelow.const _ 0
    | some x =>
      have hj : j < 16 := by
        have := (List.getElem?_eq_some_iff.mp hg).1; simpa using this
      have : x = blockW[j] := by
        rw [Vector.getElem?_toList] at hg; simp [hj] at hg; exact hg.symm
      subst this
      simp only [blockW, Vector.getElem_ofFn]; exact WordBelow.input (by omega)

/-- `shaCircuit` is well-formed. -/
theorem shaCircuit_wf : shaCircuit.Wf = true := Circuit.wf_norm shaRaw_wf

end Wf

/-! ## What the engines compute -/

/-- The input bits of `shaCircuit` for `hin` and `m`: wire `32 i + j` is bit `j` of `hin[i]`,
wire `256 + 32 i + j` bit `j` of `m[i]`. -/
def shaInput (hin : Vector UInt32 8) (m : Vector UInt32 16) (k : Nat) : Bool :=
  if h : k < 256 then hin[k / 32].toBitVec.getLsbD (k % 32)
  else if h' : k < 768 then m[(k - 256) / 32].toBitVec.getLsbD ((k - 256) % 32) else false

theorem flatMap_getD (l : List Word) (i j : Nat) (hj : j < 32) :
    (l.flatMap fun x => x.toList).getD (32 * i + j) (Lin.const false) = (l.getD i zeroW)[j] := by
  induction l generalizing i with
  | nil => simp [zeroW, constW]
  | cons x l ih =>
    rw [List.flatMap_cons]
    cases i with
    | zero =>
      rw [getD_append_left (by simp; omega)]
      simp [List.getD_eq_getElem?_getD, hj]
    | succ i =>
      rw [getD_append_right (by simp; omega)]
      simp only [Vector.length_toList, List.getD_cons_succ]
      rw [← ih i]; congr 1; omega

/-- **The emitted circuit computes the SHA-256 compression.** Evaluating the rows of
`shaCircuit` in order (what `pqtlsn-mpc` does with `sha256_compress.xorand`) from the bits of
`hin` and `m`, output `32 i + j` is bit `j` of word `i` of `sha256Compress hin m`. -/
theorem sha256_circuit_eval (hin : Vector UInt32 8) (m : Vector UInt32 16) :
    ∀ (i : Nat) (_ : i < 8) (j : Nat) (_ : j < 32),
      (shaCircuit.outputs.getD (32 * i + j) (Lin.const false)).val (shaCircuit.eval (shaInput hin m)) =
        (sha256Compress hin m)[i].toBitVec.getLsbD j := by
  intro i hi j hj
  rw [shaCircuit, Circuit.output_norm, Circuit.eval_norm]
  have hin' : shaRaw.inputs = 768 := rfl
  have h := sha256_xorand_sound _ ((Circuit.sat_norm shaRaw _).mpr (shaRaw.eval_sat shaRaw_wf (shaInput hin m))) hin m
    (fun i hi j hj => by
      rw [shaRaw.eval_input shaRaw_wf _ _ (by rw [hin']; omega)]
      have e1 : (32 * i + j) / 32 = i := by omega
      have e2 : (32 * i + j) % 32 = j := by omega
      simp [shaInput, show 32 * i + j < 256 by omega, e1, e2])
    (fun i hi j hj => by
      rw [shaRaw.eval_input shaRaw_wf _ _ (by rw [hin']; omega)]
      have e1 : (256 + 32 * i + j - 256) / 32 = i := by omega
      have e2 : (256 + 32 * i + j - 256) % 32 = j := by omega
      simp [shaInput, show ¬ 256 + 32 * i + j < 256 by omega, show 256 + 32 * i + j < 768 by omega, e1, e2])
    i hi j hj
  rw [← h]
  exact congrArg (Lin.val _) (flatMap_getD shaRun.val i j hj)

/-- FIPS 180-4 Appendix B.1 ("abc"), checked by the kernel: an instance of the specification
the theorems above are stated against. -/
theorem sha256Compress_abc : sha256Compress shaH0 abcBlock =
    #v[0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223, 0xb00361a3, 0x96177a9c, 0xb410ff61, 0xf20015ad] := by
  decide +kernel

end PqTlsn.Circuit.Sha256
