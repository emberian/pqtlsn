import PqTlsn.Circuit.Prog
import PqTlsn.Circuit.Kdf
import PqTlsn.Circuit.RespCheck

/-! # `PqTlsn.Circuit.RequestTag` — the request record's Poly1305 tag, released only on a checked ladder

The tag stage of a request record under ChaCha20-Poly1305 (`crates/pqtlsn-mpc/src/reqtag.rs`), for
`n` computing parties, `p = 2^130 - 5`. The parties' shares of the powers `P_j` of the record's
Poly1305 key `r` come from Gilboa multiplications, in which an OT sender can add an error of its
choice proportional to a power of `r`. Before this stage every party `i` has committed to its
shares under every other party's key `Δ_j` (IT-MACs over `F_p`), the public challenge `ρ` has
fixed the linear combinations

* `A_i = Σ_(q<k) ρ^q P_(i,q+1)`, `B_i = Σ_(q<k) ρ^q P_(i,q)` (`P_0 = 1` at party 0),
  `C_i = Σ_t c_t P_(i,k-t)` (the accumulator of the public ciphertext blocks `c_t`),

which an earlier stage keeps as input wires, and then the public `λ1, λ2` were drawn. Party `j`
inputs its `Δ_j`, its combined key `K_j` on the other parties' commitments of
`Z = A + λ1 B + λ2 C`, and, for every verifier `v`, its MAC `M_(j,v)` of its own `Z_j` under `Δ_v`
(`M_(j,j) = Δ_j Z_j` for itself).

The program outputs `pass` and `pass · tag`, where `tag = (Σ C_i + s) mod 2^128` and

`pass = (A = r B) ∧ ∀ v, Δ_v · Z + K_v = Σ_i M_(i,v)` (all mod `p`, sums over all parties).

Every operand is reduced on entry (`add_mod_p1305` with zero), so `reqTag_eval` holds for any 130-bit
inputs. The calls are to emitted circuits with their own theorems: `mul_mod_p1305`,
`add_mod_p1305`, `add_2e128`, and three small ones defined here (`eq_p1305`, `and2`,
`gate_128`). -/

namespace PqTlsn.Circuit.RequestTag

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.ModArith
open PqTlsn.Circuit.Arith (addModCircuit addCircuit binInput binCircuit inV vbelow_inV addMod_circuit_eval
  add_circuit_eval p1305)
open PqTlsn.Circuit.MulMod (mulModCircuit mulMod_circuit_eval)
open PqTlsn.Circuit.RespCheck (eqV eqV_sound fresh_eqV)
open PqTlsn.Circuit.Kdf (eval_congr)

set_option autoImplicit false

/-! ## Values of lists of forms -/

/-- The forms `l` are `m` long and evaluate to the low `m` bits of `X`. -/
def WN (m : Nat) (w : Nat → Bool) (l : List Lin) (X : Nat) : Prop :=
  l.length = m ∧ ∀ j, j < m → (l.getD j (Lin.const false)).val w = X.testBit j

/-- Every form of `l` reads wires below `k`. -/
def LB (k : Nat) (l : List Lin) : Prop := ∀ x ∈ l, x.below k = true

theorem LB.mono {k k' : Nat} {l : List Lin} (h : LB k l) (hk : k ≤ k') : LB k' l :=
  fun x hx => Lin.below_mono (h x hx) hk

theorem LB.append {k : Nat} {l l' : List Lin} (h : LB k l) (h' : LB k l') : LB k (l ++ l') := fun x hx => by
  rcases List.mem_append.mp hx with hx | hx
  · exact h x hx
  · exact h' x hx

/-- `m` input wires from `base`. -/
def inL (base m : Nat) : List Lin := (List.range m).map fun j => Lin.wire (base + j)

theorem inL_lb {base m k : Nat} (h : base + m ≤ k) : LB k (inL base m) := fun x hx => by
  simp only [inL, List.mem_map, List.mem_range] at hx
  obtain ⟨j, hj, rfl⟩ := hx
  simp [Lin.below, Lin.wire]; omega

theorem inL_wn (base m : Nat) (w : Nat → Bool) (X : Nat) (h : ∀ j, j < m → w (base + j) = X.testBit j) :
    WN m w (inL base m) X := by
  refine ⟨by simp [inL], fun j hj => ?_⟩
  simp only [inL, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hj, Option.map_some,
    Option.getD_some, Lin.val_wire]
  exact h j hj

/-- `m` constant zeros. -/
def zeros (m : Nat) : List Lin := List.replicate m (Lin.const false)

theorem zeros_lb (k m : Nat) : LB k (zeros m) := fun x hx => by
  simp only [zeros, List.mem_replicate] at hx
  rw [hx.2]; rfl

theorem zeros_wn (m : Nat) (w : Nat → Bool) : WN m w (zeros m) 0 := by
  refine ⟨by simp [zeros], fun j hj => ?_⟩
  simp [zeros, List.getD_eq_getElem?_getD, hj, Lin.val_const]

theorem take_wn {m : Nat} (k : Nat) (hk : k ≤ m) {w : Nat → Bool} {l : List Lin} {X : Nat} (h : WN m w l X) :
    WN k w (l.take k) (X % 2 ^ k) := by
  refine ⟨by simp [h.1, hk], fun j hj => ?_⟩
  have := h.2 j (by omega)
  simp only [List.getD_eq_getElem?_getD, List.getElem?_take, hj, ite_true] at this ⊢
  rw [this, Nat.testBit_mod_two_pow]; simp [hj]

theorem take_lb {k n : Nat} {l : List Lin} (h : LB k l) : LB k (l.take n) := fun x hx => h x (List.mem_of_mem_take hx)

/-! ## Calls of two-operand circuits -/

theorem bin_call (m : Nat) (C : Circuit) (hin : C.inputs = 2 * m) (X Y R : Nat)
    (hC : ∀ i, i < m → (C.outputs.getD i (Lin.const false)).val (C.eval (binInput m X Y)) = R.testBit i)
    (x y : List Lin) (w : Nat → Bool) (hx : WN m w x X) (hy : WN m w y Y) :
    ∀ j, j < m → callValue C (x ++ y) w j = R.testBit j := by
  intro j hj
  rw [callValue, eval_congr C (y := binInput m X Y) fun t ht => ?_]
  · exact hC j hj
  · rw [hin] at ht
    simp only [binInput, List.getD_eq_getElem?_getD]
    by_cases h : t < m
    · rw [List.getElem?_append_left (by rw [hx.1]; exact h), if_pos h]
      have := hx.2 t h; simpa [List.getD_eq_getElem?_getD] using this
    · rw [List.getElem?_append_right (by rw [hx.1]; omega), if_neg h, hx.1]
      have := hy.2 (t - m) (by omega); simpa [List.getD_eq_getElem?_getD] using this

theorem PSound.both {α : Type} {m : PB α} {P Q : (Nat → Bool) → α → Prop} (hP : PSound m P) (hQ : PSound m Q) :
    PSound m fun w a => P w a ∧ Q w a := fun n w h => ⟨hP n w h, hQ n w h⟩

theorem callP_len (name : String) (C : Circuit) (ins : List Lin) :
    PSound (callP name C ins) fun _ outs => outs.length = C.outputs.length := fun _ _ _ => by simp [callP]

theorem binP_sound (name : String) (m : Nat) (C : Circuit) (hin : C.inputs = 2 * m) (hout : C.outputs.length = m)
    (x y : List Lin) (X Y R : Nat)
    (hC : ∀ i, i < m → (C.outputs.getD i (Lin.const false)).val (C.eval (binInput m X Y)) = R.testBit i) :
    PSound (callP name C (x ++ y)) fun w o => WN m w x X → WN m w y Y → WN m w o R := by
  refine (PSound.both (PSound.call _ _ _) (callP_len _ _ _)).mono ?_
  intro w o ⟨ho, hl⟩ hx hy
  exact ⟨by rw [hl, hout], fun j hj => by rw [ho j]; exact bin_call m C hin X Y R hC x y w hx hy j hj⟩

theorem binCircuit_inputs (m : Nat) (f : Vector Lin m → Vector Lin m → B (Vector Lin m)) :
    (binCircuit m f).inputs = 2 * m := by
  simp only [binCircuit, Circuit.norm, circuit]

theorem binCircuit_outputs (m : Nat) (f : Vector Lin m → Vector Lin m → B (Vector Lin m)) :
    (binCircuit m f).outputs.length = m := by
  simp [binCircuit, Circuit.norm, circuit]

theorem mul_inputs : mulModCircuit.inputs = 2 * 130 := binCircuit_inputs _ _
theorem mul_outputs : mulModCircuit.outputs.length = 130 := binCircuit_outputs _ _
theorem add_inputs : (addModCircuit 128 p1305).inputs = 2 * 130 := binCircuit_inputs _ _
theorem add_outputs : (addModCircuit 128 p1305).outputs.length = 130 := binCircuit_outputs _ _
theorem add128_inputs : (addCircuit 126).inputs = 2 * 128 := binCircuit_inputs _ _
theorem add128_outputs : (addCircuit 126).outputs.length = 128 := binCircuit_outputs _ _

/-- `(X · Y) mod p` (`mul_mod_p1305`). -/
def mulP (x y : List Lin) : PB (List Lin) := callP "mul_mod_p1305" mulModCircuit (x ++ y)

theorem mulP_sound (x y : List Lin) (X Y : Nat) (hX : X < 2 ^ 130) (hY : Y < 2 ^ 130) :
    PSound (mulP x y) fun w o => WN 130 w x X → WN 130 w y Y → WN 130 w o (X * Y % p1305) :=
  binP_sound _ 130 _ mul_inputs mul_outputs x y X Y _ (mulMod_circuit_eval X Y hX hY)

/-- `(X + Y) mod p` for `X, Y < p` (`add_mod_p1305`). -/
def addP (x y : List Lin) : PB (List Lin) := callP "add_mod_p1305" (addModCircuit 128 p1305) (x ++ y)

theorem addP_sound (x y : List Lin) (X Y : Nat) (hX : X < 2 ^ 130) (hY : Y < 2 ^ 130) (hXY : X + Y < 2 * p1305) :
    PSound (addP x y) fun w o => WN 130 w x X → WN 130 w y Y → WN 130 w o ((X + Y) % p1305) :=
  binP_sound _ 130 _ add_inputs add_outputs x y X Y _
    (addMod_circuit_eval 128 p1305 X Y hX hY (by simp [p1305]) (by simp [p1305]) hXY)

/-- `X mod p` for any 130-bit `X`. -/
def canonP (x : List Lin) : PB (List Lin) := addP x (zeros 130)

theorem canonP_sound (x : List Lin) (X : Nat) (hX : X < 2 ^ 130) :
    PSound (canonP x) fun w o => WN 130 w x X → WN 130 w o (X % p1305) :=
  (addP_sound x (zeros 130) X 0 hX (by decide) (by simp only [p1305]; omega)).mono fun w o h hx => by
    simpa using h hx (zeros_wn 130 w)

/-- `(X + Y) mod 2^128` (`add_2e128`). -/
def add128P (x y : List Lin) : PB (List Lin) := callP "add_2e128" (addCircuit 126) (x ++ y)

theorem add128P_sound (x y : List Lin) (X Y : Nat) :
    PSound (add128P x y) fun w o => WN 128 w x X → WN 128 w y Y → WN 128 w o (X + Y) :=
  binP_sound _ 128 _ add128_inputs add128_outputs x y X Y _ (add_circuit_eval 126 X Y)

/-! ## Three small circuits -/

/-- `X = Y` on 130 bits: one output. -/
def eqAct : B Lin := eqV (m := 129) (inV 130 0) (inV 130 130)

def eqCircuit : Circuit := (circuit 260 eqAct fun o => [o]).norm

theorem eqAct_fresh : Fresh eqAct 260 fun n o => o.below n = true :=
  fresh_eqV (vbelow_inV _ _ _ (by omega)) (vbelow_inV _ _ _ (by omega))

/-- **The emitted equality circuit** (`eq_p1305`): for `X, Y < 2^130`, output 0 is `X = Y`. -/
theorem eq_circuit_eval (X Y : Nat) (hX : X < 2 ^ 130) (hY : Y < 2 ^ 130) :
    (eqCircuit.outputs.getD 0 (Lin.const false)).val (eqCircuit.eval (binInput 130 X Y)) = decide (X = Y) := by
  rw [eqCircuit, Circuit.output_norm, Circuit.eval_norm]
  have hwf := Fresh.wf eqAct_fresh fun o => [o]
  have hin := (circuit 260 eqAct fun o => [o]).eval_input hwf (binInput 130 X Y)
  have h := (eqV_sound (m := 129) (inV 130 0) (inV 130 130) X Y hX hY).circuit 260 (fun o => [o]) _
    ((circuit 260 eqAct fun o => [o]).eval_sat hwf (binInput 130 X Y))
    (fun j hj => by
      rw [show (inV 130 0)[j] = Lin.wire j by simp [inV], Lin.val_wire, hin j (by show j < 260; omega)]
      simp [binInput, hj])
    (fun j hj => by
      rw [show (inV 130 130)[j] = Lin.wire (130 + j) by simp [inV], Lin.val_wire,
        hin (130 + j) (by show 130 + j < 260; omega)]
      simp [binInput, show ¬ (130 + j < 130) by omega])
  exact h

theorem eq_inputs : eqCircuit.inputs = 2 * 130 := rfl
theorem eq_outputs : eqCircuit.outputs.length = 1 := by simp [eqCircuit, Circuit.norm, circuit]

/-- `x_0 ∧ x_1`. -/
def and2Act : B Lin := emit (Lin.wire 0) (Lin.wire 1) (Lin.const false)

def and2Circuit : Circuit := (circuit 2 and2Act fun o => [o]).norm

theorem and2Act_fresh : Fresh and2Act 2 fun n o => o.below n = true :=
  fresh_emit (by simp [Lin.below, Lin.wire]) (by simp [Lin.below, Lin.wire]) rfl

/-- **The emitted conjunction** (`and2`). -/
theorem and2_circuit_eval (x : Nat → Bool) :
    (and2Circuit.outputs.getD 0 (Lin.const false)).val (and2Circuit.eval x) = (x 0 && x 1) := by
  rw [and2Circuit, Circuit.output_norm, Circuit.eval_norm]
  have hwf := Fresh.wf and2Act_fresh fun o => [o]
  have hin := (circuit 2 and2Act fun o => [o]).eval_input hwf x
  have h := (Sound.emit (Lin.wire 0) (Lin.wire 1) (Lin.const false)).circuit 2 (fun o => [o]) _
    ((circuit 2 and2Act fun o => [o]).eval_sat hwf x)
  show Lin.val _ ((and2Act.run 2).val) = _
  refine h.trans ?_
  rw [Lin.val_wire, Lin.val_wire, hin 0 (by decide), hin 1 (by decide), Lin.val_const, Bool.xor_false]

theorem and2_inputs : and2Circuit.inputs = 2 := rfl
theorem and2_outputs : and2Circuit.outputs.length = 1 := by simp [and2Circuit, Circuit.norm, circuit]

/-- `g · t` bitwise: `g` at input 0, `t` at `1 .. 128`. -/
def gateAct : B (Vector Lin 128) := muxN (Lin.wire 0) (inV 128 1) (constN 128 0)

def gateCircuit : Circuit := (circuit 129 gateAct fun o => o.toList).norm

theorem gateAct_fresh : Fresh gateAct 129 fun n o => VBelow n o :=
  fresh_muxN (by simp [Lin.below, Lin.wire]) (vbelow_inV _ _ _ (by omega)) (vbelow_constN _ _ _)

/-- **The emitted gate** (`gate_128`): output `i` is `x_0 ∧ T_i` when inputs `1 .. 128` hold `T`. -/
theorem gate_circuit_eval (x : Nat → Bool) (T : Nat) (hT : ∀ i, i < 128 → x (1 + i) = T.testBit i) :
    ∀ i, i < 128 → (gateCircuit.outputs.getD i (Lin.const false)).val (gateCircuit.eval x) = (x 0 && T.testBit i) := by
  intro i hi
  rw [gateCircuit, Circuit.output_norm, Circuit.eval_norm]
  have hwf := Fresh.wf gateAct_fresh fun o => o.toList
  have hin := (circuit 129 gateAct fun o => o.toList).eval_input hwf x
  have h := (muxN_sound (Lin.wire 0) (inV 128 1) (constN 128 0) T 0).circuit 129 (fun o => o.toList) _
    ((circuit 129 gateAct fun o => o.toList).eval_sat hwf x)
    (fun _ j hj => by
      rw [show (inV 128 1)[j] = Lin.wire (1 + j) by simp [inV], Lin.val_wire, hin (1 + j) (by show 1 + j < 129; omega)]
      exact hT j hj)
    (fun _ => DenV.constN _ 128 0)
  show Lin.val _ (((gateAct.run 129).val.toList).getD i (Lin.const false)) = _
  rw [List.getD_eq_getElem?_getD, Vector.getElem?_toList, Vector.getElem?_eq_getElem hi, Option.getD_some]
  refine (h i hi).trans ?_
  rw [Lin.val_wire, hin 0 (by decide)]
  cases x 0 <;> simp

theorem gate_inputs : gateCircuit.inputs = 129 := rfl
theorem gate_outputs : gateCircuit.outputs.length = 128 := by simp [gateCircuit, Circuit.norm, circuit]

/-! ## Calls of the small circuits -/

/-- A one-form list evaluating to `b`. -/
def WB (w : Nat → Bool) (l : List Lin) (b : Bool) : Prop := l.length = 1 ∧ (l.getD 0 (Lin.const false)).val w = b

theorem bin_input_congr (m : Nat) (x y : List Lin) (X Y : Nat) (w : Nat → Bool) (hx : WN m w x X) (hy : WN m w y Y) :
    ∀ t, t < 2 * m → ((x ++ y).getD t (Lin.const false)).val w = binInput m X Y t := by
  intro t ht
  simp only [binInput, List.getD_eq_getElem?_getD]
  by_cases h : t < m
  · rw [List.getElem?_append_left (by rw [hx.1]; exact h), if_pos h]
    have := hx.2 t h; simpa [List.getD_eq_getElem?_getD] using this
  · rw [List.getElem?_append_right (by rw [hx.1]; omega), if_neg h, hx.1]
    have := hy.2 (t - m) (by omega); simpa [List.getD_eq_getElem?_getD] using this

/-- `X = Y` (`eq_p1305`). -/
def eqP (x y : List Lin) : PB (List Lin) := callP "eq_p1305" eqCircuit (x ++ y)

theorem eqP_sound (x y : List Lin) (X Y : Nat) (hX : X < 2 ^ 130) (hY : Y < 2 ^ 130) :
    PSound (eqP x y) fun w o => WN 130 w x X → WN 130 w y Y → WB w o (decide (X = Y)) := by
  refine (PSound.both (PSound.call _ _ _) (callP_len _ _ _)).mono ?_
  intro w o ⟨ho, hl⟩ hx hy
  refine ⟨by rw [hl, eq_outputs], ?_⟩
  rw [ho 0, callValue, eval_congr eqCircuit (y := binInput 130 X Y) fun t ht => ?_]
  · exact eq_circuit_eval X Y hX hY
  · rw [eq_inputs] at ht
    exact bin_input_congr 130 x y X Y w hx hy t ht

/-- `A ∧ B` (`and2`). -/
def andP (a b : List Lin) : PB (List Lin) := callP "and2" and2Circuit (a ++ b)

theorem andP_sound (a b : List Lin) (A B : Bool) :
    PSound (andP a b) fun w o => WB w a A → WB w b B → WB w o (A && B) := by
  refine (PSound.both (PSound.call _ _ _) (callP_len _ _ _)).mono ?_
  intro w o ⟨ho, hl⟩ ha hb
  refine ⟨by rw [hl, and2_outputs], ?_⟩
  rw [ho 0, callValue, and2_circuit_eval]
  have h0 : (a ++ b).getD 0 (Lin.const false) = a.getD 0 (Lin.const false) := by
    simp only [List.getD_eq_getElem?_getD]; rw [List.getElem?_append_left (by rw [ha.1]; decide)]
  have h1 : (a ++ b).getD 1 (Lin.const false) = b.getD 0 (Lin.const false) := by
    simp only [List.getD_eq_getElem?_getD]; rw [List.getElem?_append_right (by simp [ha.1]), ha.1]
  rw [h0, h1, ha.2, hb.2]

/-- `G · T` bitwise (`gate_128`). -/
def gateP (g t : List Lin) : PB (List Lin) := callP "gate_128" gateCircuit (g ++ t)

theorem gateP_sound (g t : List Lin) (G : Bool) (T : Nat) :
    PSound (gateP g t) fun w o => WB w g G → WN 128 w t T →
      o.length = 128 ∧ ∀ i, i < 128 → (o.getD i (Lin.const false)).val w = (G && T.testBit i) := by
  refine (PSound.both (PSound.call _ _ _) (callP_len _ _ _)).mono ?_
  intro w o ⟨ho, hl⟩ hg ht
  refine ⟨by rw [hl, gate_outputs], fun i hi => ?_⟩
  rw [ho i, callValue, gate_circuit_eval _ T (fun j hj => ?_) i hi]
  · simp only [List.getD_eq_getElem?_getD]
    rw [List.getElem?_append_left (by rw [hg.1]; decide)]
    have := hg.2; simp only [List.getD_eq_getElem?_getD] at this; rw [this]
  · simp only [List.getD_eq_getElem?_getD]
    rw [List.getElem?_append_right (by rw [hg.1]; omega), hg.1, show 1 + j - 1 = j by omega]
    have := ht.2 j hj; simpa [List.getD_eq_getElem?_getD] using this

/-! ## Sums over the parties -/

def psum (G : Nat → Nat) (m : Nat) : Nat := ((List.range m).map G).sum

theorem psum_succ (G : Nat → Nat) (m : Nat) : psum G (m + 1) = psum G m + G m := by
  simp [psum, List.range_succ]

/-- `Σ_(i<m) G i mod p`, every term reduced first. -/
def sumP (g : Nat → List Lin) : Nat → PB (List Lin)
  | 0 => pure (zeros 130)
  | m + 1 => do
    let s ← sumP g m
    let t ← canonP (g m)
    addP s t

theorem lt_p_130 {X : Nat} (h : X < p1305) : X < 2 ^ 130 := by simp only [p1305] at h ⊢; omega

theorem mod_p_lt (X : Nat) : X % p1305 < p1305 := Nat.mod_lt _ (by decide)

theorem sumP_sound (g : Nat → List Lin) (G : Nat → Nat) (hG : ∀ i, G i < 2 ^ 130) :
    ∀ m, PSound (sumP g m) fun w o => (∀ i, i < m → WN 130 w (g i) (G i)) → WN 130 w o (psum G m % p1305)
  | 0 => PSound.pure _ fun w _ => by simpa [psum] using zeros_wn 130 w
  | m + 1 => by
    have hp := mod_p_lt (psum G m)
    have hq := mod_p_lt (G m)
    refine PSound.bind (sumP_sound g G hG m) fun s => PSound.bind (canonP_sound (g m) (G m) (hG m)) fun t =>
      (addP_sound s t _ _ (lt_p_130 hp) (lt_p_130 hq) (by omega)).mono ?_
    intro w o h ht hs hall
    have := h (hs fun i hi => hall i (by omega)) (ht (hall m (by omega)))
    rw [psum_succ, Nat.add_mod]; exact this

/-! ## The program -/

/-- The header: `r` at 0 (130 bits), `s` at 130 (128), `λ1` at 258, `λ2` at 388. -/
def hdr : Nat := 518

/-- A party's block: `A, B, C, Δ, K`, then its MAC towards each of the `n` verifiers. -/
def blk (n : Nat) : Nat := 650 + 130 * n

/-- Field `f` of party `i`. -/
def fld (n i f : Nat) : Nat := hdr + blk n * i + 130 * f

def fIn (n i f : Nat) : List Lin := inL (fld n i f) 130

def reqInputs (n : Nat) : Nat := hdr + blk n * n

theorem fld_le (n i f : Nat) (hi : i < n) (hf : f < 5 + n) : fld n i f + 130 ≤ reqInputs n := by
  unfold fld reqInputs blk
  have h1 : (650 + 130 * n) * (i + 1) ≤ (650 + 130 * n) * n := Nat.mul_le_mul_left _ hi
  rw [Nat.mul_succ] at h1
  omega

/-- Verifier `j`'s check: `Δ_j Z + K_j = Σ_i M_(i,j)` mod `p`. -/
def macOk (n : Nat) (F : Nat → Nat → Nat) (Z j : Nat) : Bool :=
  decide ((F j 3 * Z + F j 4) % p1305 = psum (fun i => F i (5 + j)) n % p1305)

/-- The verifiers `0 .. j-1`, conjoined onto `ok0`. -/
def verP (n : Nat) (z ok0 : List Lin) : Nat → PB (List Lin)
  | 0 => pure ok0
  | j + 1 => do
    let ok ← verP n z ok0 j
    let dz ← mulP (fIn n j 3) z
    let kk ← canonP (fIn n j 4)
    let lhs ← addP dz kk
    let rhs ← sumP (fun i => fIn n i (5 + j)) n
    let e ← eqP lhs rhs
    andP ok e

/-- The parties' inputs hold the values `F i f`. -/
def Fields (n : Nat) (w : Nat → Bool) (F : Nat → Nat → Nat) : Prop :=
  ∀ i, i < n → ∀ f, f < 5 + n → WN 130 w (fIn n i f) (F i f)

theorem verP_sound (n : Nat) (z ok0 : List Lin) (Z : Nat) (hZ : Z < p1305) (b0 : Bool) (F : Nat → Nat → Nat)
    (hF : ∀ i f, F i f < 2 ^ 130) :
    ∀ j, j ≤ n → PSound (verP n z ok0 j) fun w o => WN 130 w z Z → WB w ok0 b0 → Fields n w F →
      WB w o (b0 && (List.range j).all (macOk n F Z))
  | 0, _ => PSound.pure _ fun w _ h0 _ => by simpa using h0
  | j + 1, hj => by
    have h1 := mod_p_lt (F j 3 * Z)
    have h2 := mod_p_lt (F j 4)
    have h3 := mod_p_lt ((F j 3 * Z % p1305 + F j 4 % p1305))
    have h4 := mod_p_lt (psum (fun i => F i (5 + j)) n)
    refine PSound.bind (verP_sound n z ok0 Z hZ b0 F hF j (by omega)) fun ok => ?_
    refine PSound.bind (mulP_sound (fIn n j 3) z (F j 3) Z (hF j 3) (lt_p_130 hZ)) fun dz => ?_
    refine PSound.bind (canonP_sound (fIn n j 4) (F j 4) (hF j 4)) fun kk => ?_
    refine PSound.bind (addP_sound dz kk _ _ (lt_p_130 h1) (lt_p_130 h2) (by omega)) fun lhs => ?_
    refine PSound.bind (sumP_sound (fun i => fIn n i (5 + j)) (fun i => F i (5 + j)) (fun i => hF i _) n) fun rhs => ?_
    refine PSound.bind (eqP_sound lhs rhs _ _ (lt_p_130 h3) (lt_p_130 h4)) fun e =>
      (andP_sound ok e (b0 && (List.range j).all (macOk n F Z))
        (decide ((F j 3 * Z % p1305 + F j 4 % p1305) % p1305 = psum (fun i => F i (5 + j)) n % p1305))).mono ?_
    intro w o hand he hrhs hlhs hkk hdz hok hz h0 hfs
    have vdz := hdz (hfs j (by omega) 3 (by omega)) hz
    have vkk := hkk (hfs j (by omega) 4 (by omega))
    have vrhs := hrhs fun i hi => hfs i hi (5 + j) (by omega)
    have := hand (hok hz h0 hfs) (he (hlhs vdz vkk) vrhs)
    rw [List.range_succ, List.all_append, ← Bool.and_assoc]
    simpa [macOk, ← Nat.add_mod] using this

/-- The tag's bits below `2^128` do not see the reduction of the low limb. -/
theorem tag_bit (x s i : Nat) (hi : i < 128) : (x % 2 ^ 128 + s).testBit i = ((x + s) % 2 ^ 128).testBit i := by
  have e : (x % 2 ^ 128 + s) % 2 ^ 128 = (x + s) % 2 ^ 128 := Nat.mod_add_mod x (2 ^ 128) s
  rw [← e, Nat.testBit_mod_two_pow]; simp [hi]

theorem z_mod (a x y : Nat) : ((a + x % p1305) % p1305 + y % p1305) % p1305 = (a + x + y) % p1305 := by
  simp only [Nat.add_mod_mod, Nat.mod_add_mod]

def reqP (n : Nat) : PB (List Lin) := do
  let a ← sumP (fun i => fIn n i 0) n
  let b ← sumP (fun i => fIn n i 1) n
  let c ← sumP (fun i => fIn n i 2) n
  let rb ← mulP (inL 0 130) b
  let ok0 ← eqP a rb
  let x1 ← mulP b (inL 258 130)
  let x2 ← mulP c (inL 388 130)
  let z1 ← addP a x1
  let z ← addP z1 x2
  let ok ← verP n z ok0 n
  let t ← add128P (c.take 128) (inL 130 128)
  let g ← gateP ok t
  pure (ok ++ g)

/-- What the program decides: the recurrence and every verifier's MAC check (the module docstring). -/
def reqPass (n : Nat) (F : Nat → Nat → Nat) (r l1 l2 : Nat) : Bool :=
  let a := psum (F · 0) n % p1305
  let b := psum (F · 1) n % p1305
  let c := psum (F · 2) n % p1305
  decide (a = r * b % p1305) && (List.range n).all (macOk n F ((a + b * l1 + c * l2) % p1305))

/-- The Poly1305 tag of the summed accumulator. -/
def reqTag (n : Nat) (F : Nat → Nat → Nat) (s : Nat) : Nat := (psum (F · 2) n % p1305 + s) % 2 ^ 128

theorem reqP_sound (n : Nat) (F : Nat → Nat → Nat) (hF : ∀ i f, F i f < 2 ^ 130) (r s l1 l2 : Nat)
    (hr : r < 2 ^ 130) (hl1 : l1 < 2 ^ 130) (hl2 : l2 < 2 ^ 130) :
    PSound (reqP n) fun w o => WN 130 w (inL 0 130) r → WN 128 w (inL 130 128) s → WN 130 w (inL 258 130) l1 →
      WN 130 w (inL 388 130) l2 → Fields n w F →
      o.length = 129 ∧ (o.getD 0 (Lin.const false)).val w = reqPass n F r l1 l2 ∧
        ∀ i, i < 128 → (o.getD (1 + i) (Lin.const false)).val w = (reqPass n F r l1 l2 && (reqTag n F s).testBit i) := by
  unfold reqP
  let A := psum (F · 0) n % p1305
  let Bv := psum (F · 1) n % p1305
  let C := psum (F · 2) n % p1305
  have hA := mod_p_lt (psum (F · 0) n)
  have hB := mod_p_lt (psum (F · 1) n)
  have hC := mod_p_lt (psum (F · 2) n)
  have hx1 := mod_p_lt (Bv * l1)
  have hx2 := mod_p_lt (C * l2)
  have hz1 := mod_p_lt (A + Bv * l1 % p1305)
  have hz := mod_p_lt ((A + Bv * l1 % p1305) % p1305 + C * l2 % p1305)
  refine PSound.bind (sumP_sound _ (F · 0) (fun i => hF i 0) n) fun a => ?_
  refine PSound.bind (sumP_sound _ (F · 1) (fun i => hF i 1) n) fun b => ?_
  refine PSound.bind (sumP_sound _ (F · 2) (fun i => hF i 2) n) fun c => ?_
  refine PSound.bind (mulP_sound (inL 0 130) b r Bv hr (lt_p_130 hB)) fun rb => ?_
  refine PSound.bind (eqP_sound a rb A (r * Bv % p1305) (lt_p_130 hA) (lt_p_130 (mod_p_lt _))) fun ok0 => ?_
  refine PSound.bind (mulP_sound b (inL 258 130) Bv l1 (lt_p_130 hB) hl1) fun x1 => ?_
  refine PSound.bind (mulP_sound c (inL 388 130) C l2 (lt_p_130 hC) hl2) fun x2 => ?_
  refine PSound.bind (addP_sound a x1 _ _ (lt_p_130 hA) (lt_p_130 hx1) (by omega)) fun z1 => ?_
  refine PSound.bind (addP_sound z1 x2 _ _ (lt_p_130 hz1) (lt_p_130 hx2) (by omega)) fun z => ?_
  refine PSound.bind (verP_sound n z ok0 _ hz (decide (A = r * Bv % p1305)) F hF n (Nat.le_refl _)) fun ok => ?_
  refine PSound.bind (add128P_sound (c.take 128) (inL 130 128) (C % 2 ^ 128) s) fun t => ?_
  refine PSound.bind (gateP_sound ok t (reqPass n F r l1 l2) ((C % 2 ^ 128) + s)) fun g => PSound.pure _ ?_
  intro w hg ht hok hz' hz1' hx2' hx1' hok0 hrb hc hb ha hrw hsw hl1w hl2w hfs
  have va := ha fun i hi => hfs i hi 0 (by omega)
  have vb := hb fun i hi => hfs i hi 1 (by omega)
  have vc := hc fun i hi => hfs i hi 2 (by omega)
  have vz := hz' (hz1' va (hx1' vb hl1w)) (hx2' vc hl2w)
  have vok := hok vz (hok0 va (hrb hrw vb)) hfs
  have epass : (decide (A = r * Bv % p1305) && (List.range n).all
      (macOk n F (((A + Bv * l1 % p1305) % p1305 + C * l2 % p1305) % p1305))) = reqPass n F r l1 l2 := by
    rw [z_mod]; rfl
  rw [epass] at vok
  have vt := ht (take_wn 128 (by omega) vc) hsw
  obtain ⟨gl, gv⟩ := hg vok vt
  refine ⟨by simp [vok.1, gl], ?_, fun i hi => ?_⟩
  · simp only [List.getD_eq_getElem?_getD]
    rw [List.getElem?_append_left (by rw [vok.1]; decide)]
    have := vok.2; simp only [List.getD_eq_getElem?_getD] at this; exact this
  · have := gv i hi
    simp only [List.getD_eq_getElem?_getD] at this ⊢
    rw [List.getElem?_append_right (by rw [vok.1]; omega), vok.1, show 1 + i - 1 = i by omega, this, reqTag,
      tag_bit _ _ _ hi]

/-! ## Well-formedness -/

theorem pcall {k : Nat} (name : String) (C : Circuit) {x y : List Lin} (hx : LB k x) (hy : LB k y) :
    PFresh (callP name C (x ++ y)) k fun n o => LB n o := PFresh.call name C (hx.append hy)

theorem pfresh_sumP (g : Nat → List Lin) (k : Nat) :
    ∀ m, (∀ i, i < m → LB k (g i)) → PFresh (sumP g m) k fun n o => LB n o
  | 0, _ => PFresh.pure _ fun n _ => zeros_lb n 130
  | m + 1, hg => by
    refine PFresh.bind (pfresh_sumP g k m fun i hi => hg i (by omega)) fun s n1 h1 hs => ?_
    refine PFresh.bind (pcall _ _ ((hg m (by omega)).mono h1) (zeros_lb n1 130)) fun t n2 h2 ht => ?_
    exact pcall _ _ (hs.mono h2) ht

theorem fIn_lb (n i f k : Nat) (hi : i < n) (hf : f < 5 + n) (hk : reqInputs n ≤ k) : LB k (fIn n i f) :=
  inL_lb (by have := fld_le n i f hi hf; omega)

theorem pfresh_verP (n : Nat) (z ok0 : List Lin) (k : Nat) (hk : reqInputs n ≤ k) (hz : LB k z) (h0 : LB k ok0) :
    ∀ j, j ≤ n → PFresh (verP n z ok0 j) k fun m o => LB m o
  | 0, _ => PFresh.pure _ fun m hm => h0.mono hm
  | j + 1, hj => by
    refine PFresh.bind (pfresh_verP n z ok0 k hk hz h0 j (by omega)) fun ok n1 h1 hok => ?_
    refine PFresh.bind (pcall _ _ (fIn_lb n j 3 n1 (by omega) (by omega) (by omega)) (hz.mono h1))
      fun dz n2 h2 hdz => ?_
    refine PFresh.bind (pcall _ _ (fIn_lb n j 4 n2 (by omega) (by omega) (by omega)) (zeros_lb n2 130))
      fun kk n3 h3 hkk => ?_
    refine PFresh.bind (pcall _ _ (hdz.mono h3) hkk) fun lhs n4 h4 hlhs => ?_
    refine PFresh.bind (pfresh_sumP _ n4 n fun i hi => fIn_lb n i (5 + j) n4 hi (by omega) (by omega))
      fun rhs n5 h5 hrhs => ?_
    refine PFresh.bind (pcall _ _ (hlhs.mono h5) hrhs) fun e n6 h6 he => ?_
    exact pcall _ _ (hok.mono (by omega)) he

theorem pfresh_reqP (n : Nat) : PFresh (reqP n) (reqInputs n) fun m o => LB m o := by
  unfold reqP
  have hk0 : hdr ≤ reqInputs n := by unfold reqInputs; omega
  refine PFresh.bind (pfresh_sumP _ _ n fun i hi => fIn_lb n i 0 _ hi (by omega) (Nat.le_refl _)) fun a n1 h1 ha => ?_
  refine PFresh.bind (pfresh_sumP _ _ n fun i hi => fIn_lb n i 1 _ hi (by omega) h1) fun b n2 h2 hb => ?_
  refine PFresh.bind (pfresh_sumP _ _ n fun i hi => fIn_lb n i 2 _ hi (by omega) (by omega)) fun c n3 h3 hc => ?_
  have hd : ∀ m, n3 ≤ m → hdr ≤ m := fun m hm => by omega
  refine PFresh.bind (pcall _ _ (inL_lb (by have := hd n3 (Nat.le_refl _); unfold hdr at this; omega))
    ((hb.mono h3))) fun rb n4 h4 hrb => ?_
  refine PFresh.bind (pcall _ _ ((ha.mono (by omega))) hrb) fun ok0 n5 h5 hok0 => ?_
  refine PFresh.bind (pcall _ _ (hb.mono (by omega))
    (inL_lb (by have := hd n5 (by omega); unfold hdr at this; omega))) fun x1 n6 h6 hx1 => ?_
  refine PFresh.bind (pcall _ _ (hc.mono (by omega))
    (inL_lb (by have := hd n6 (by omega); unfold hdr at this; omega))) fun x2 n7 h7 hx2 => ?_
  refine PFresh.bind (pcall _ _ (ha.mono (by omega)) (hx1.mono h7)) fun z1 n8 h8 hz1 => ?_
  refine PFresh.bind (pcall _ _ hz1 (hx2.mono h8)) fun z n9 h9 hz => ?_
  refine PFresh.bind (pfresh_verP n z ok0 n9 (by omega) hz (hok0.mono (by omega)) n (Nat.le_refl _))
    fun ok n10 h10 hok => ?_
  refine PFresh.bind (pcall _ _ (take_lb (hc.mono (by omega)))
    (inL_lb (by have := hd n10 (by omega); unfold hdr at this; omega))) fun t n11 h11 ht => ?_
  refine PFresh.bind (pcall _ _ (hok.mono h11) ht) fun g n12 h12 hg => ?_
  exact PFresh.pure _ fun m hm => ((hok.mono (by omega)).append hg).mono hm

/-- The program for `n` computing parties. -/
def reqProg (n : Nat) : Prog := program (reqInputs n) (reqP n) id

theorem reqProg_wf (n : Nat) : (reqProg n).Wf = true := PFresh.wf (pfresh_reqP n) _

/-- **The emitted request-tag program** (`req_tag_n<n>`). On any input whose fields hold the values
named (any 130-bit `r`, `λ1`, `λ2` and party fields `F i f`; any 128-bit `s`), output 0 is
`reqPass` and output `1 + i` (`i < 128`) is `reqPass ∧` bit `i` of `reqTag`: the tag leaves the
computation only when the recurrence and every verifier's MAC check hold. -/
theorem reqTag_eval (n : Nat) (x : Nat → Bool) (F : Nat → Nat → Nat) (hF : ∀ i f, F i f < 2 ^ 130)
    (r s l1 l2 : Nat) (hr : r < 2 ^ 130) (hl1 : l1 < 2 ^ 130) (hl2 : l2 < 2 ^ 130)
    (hrx : ∀ j, j < 130 → x j = r.testBit j) (hsx : ∀ j, j < 128 → x (130 + j) = s.testBit j)
    (hl1x : ∀ j, j < 130 → x (258 + j) = l1.testBit j) (hl2x : ∀ j, j < 130 → x (388 + j) = l2.testBit j)
    (hFx : ∀ i, i < n → ∀ f, f < 5 + n → ∀ j, j < 130 → x (fld n i f + j) = (F i f).testBit j) :
    ((reqProg n).outputs.getD 0 (Lin.const false)).val ((reqProg n).eval x) = reqPass n F r l1 l2 ∧
      ∀ i, i < 128 → ((reqProg n).outputs.getD (1 + i) (Lin.const false)).val ((reqProg n).eval x) =
        (reqPass n F r l1 l2 && (reqTag n F s).testBit i) := by
  have hwf := reqProg_wf n
  have hin := (reqProg n).eval_input hwf x
  have hk0 : hdr ≤ reqInputs n := by unfold reqInputs; omega
  have win : ∀ base m V, base + m ≤ reqInputs n → (∀ j, j < m → x (base + j) = V.testBit j) →
      WN m ((reqProg n).eval x) (inL base m) V := fun base m V hb h =>
    inL_wn base m _ V fun j hj => by rw [hin (base + j) (by show _ < reqInputs n; omega)]; exact h j hj
  have h := (reqP_sound n F hF r s l1 l2 hr hl1 hl2).program (reqInputs n) id _ ((reqProg n).eval_sat hwf x)
    (win 0 130 r (by unfold hdr at hk0; omega) fun j hj => by simpa using hrx j hj)
    (win 130 128 s (by unfold hdr at hk0; omega) hsx) (win 258 130 l1 (by unfold hdr at hk0; omega) hl1x)
    (win 388 130 l2 (by unfold hdr at hk0; omega) hl2x)
    (fun i hi f hf => win _ 130 _ (fld_le n i f hi hf) (hFx i hi f hf))
  exact ⟨h.2.1, h.2.2⟩

/-- The specification takes both values: with every field 0 and `r = 0` it passes and the tag is `s`;
with one party's `A` share 1 it fails (`1 ≠ 0 · 0`). -/
example : reqPass 2 (fun _ _ => 0) 0 0 0 = true ∧ reqTag 2 (fun _ _ => 0) 7 = 7 ∧
    reqPass 2 (fun i f => if i = 0 ∧ f = 0 then 1 else 0) 0 0 0 = false := by
  decide

end PqTlsn.Circuit.RequestTag
