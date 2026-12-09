import PqTlsn.Circuit.XorAnd

/-! # `PqTlsn.Circuit.Prog` — programs of calls to proved circuits

A program applies emitted circuits (`PqTlsn.Circuit.XorAnd.Circuit`, each with its own theorem)
to XOR forms of earlier wires. A call of a circuit `C` defines `C.outputs.length` new wires, the
outputs of `C` evaluated on the values of the call's input forms. XOR, constants and bit
reordering between calls are forms, so they cost nothing.

* `Call.value`, `Call.Holds`, `Prog.Sat`: the relation; `Prog.eval`: assigning the calls in order,
  which is what `pqtlsn-mpc` does (it replays each callee on the call's input bits), and
  `Prog.eval_sat`: on a well-formed program the evaluation satisfies every call.
* `PB`: a builder with `callP`, and `PSound`, its program logic (as `Sound` for rows).
* `PFresh`: well-formedness through the builder.

A theorem about a program is therefore stated with each callee's own theorem
(`sha256_circuit_eval`, ...) rewriting `Call.value` into the callee's specification. -/

namespace PqTlsn.Circuit.Prog

open PqTlsn.Circuit.XorAnd

set_option autoImplicit false

/-- The values `C` outputs when its input `i` is the form `ins[i]` evaluated under `w`. -/
def callValue (C : Circuit) (ins : List Lin) (w : Nat → Bool) (k : Nat) : Bool :=
  (C.outputs.getD k (Lin.const false)).val (C.eval fun i => (ins.getD i (Lin.const false)).val w)

/-- A call of `callee` (emitted under `name`) on the forms `ins`, defining the wires
`out .. out + callee.outputs.length - 1`. -/
structure Call where
  name : String
  callee : Circuit
  ins : List Lin
  out : Nat

def Call.Holds (w : Nat → Bool) (c : Call) : Prop :=
  ∀ k, k < c.callee.outputs.length → w (c.out + k) = callValue c.callee c.ins w k

structure Prog where
  inputs : Nat
  calls : List Call
  outputs : List Lin

def Prog.Sat (P : Prog) (w : Nat → Bool) : Prop := ∀ c ∈ P.calls, c.Holds w

/-! ## Evaluation in order -/

/-- Starting at wire `n`, each call defines the next block of wires from earlier wires only. -/
def callsWf : Nat → List Call → Bool
  | _, [] => true
  | n, c :: cs => (c.out == n && c.ins.all (·.below n)) && callsWf (n + c.callee.outputs.length) cs

def Prog.Wf (P : Prog) : Bool := callsWf P.inputs P.calls

def Call.assign (c : Call) (w : Nat → Bool) : Nat → Bool := fun i =>
  if c.out ≤ i ∧ i < c.out + c.callee.outputs.length then callValue c.callee c.ins w (i - c.out) else w i

def evalCalls : (Nat → Bool) → List Call → (Nat → Bool)
  | w, [] => w
  | w, c :: cs => evalCalls (c.assign w) cs

def Prog.eval (P : Prog) (x : Nat → Bool) : Nat → Bool :=
  evalCalls (fun i => if i < P.inputs then x i else false) P.calls

theorem callValue_congr (C : Circuit) {ins : List Lin} {w w' : Nat → Bool}
    (h : ∀ l ∈ ins, l.val w = l.val w') (k : Nat) : callValue C ins w k = callValue C ins w' k := by
  unfold callValue
  congr 2
  funext i
  simp only [List.getD_eq_getElem?_getD]
  cases hg : ins[i]? with
  | none => rfl
  | some l => exact h l (List.mem_of_getElem? hg)

theorem evalCalls_below : ∀ (n : Nat) (cs : List Call) (w : Nat → Bool), callsWf n cs = true →
    ∀ i, i < n → evalCalls w cs i = w i
  | _, [], _, _, _, _ => rfl
  | n, c :: cs, w, h, i, hi => by
    simp only [callsWf, Bool.and_eq_true, beq_iff_eq] at h
    simp only [evalCalls]
    rw [evalCalls_below _ cs _ h.2 i (by omega)]
    simp only [Call.assign, h.1.1]
    rw [ite_eq_right_iff.mpr (fun h' => absurd h'.1 (by omega))]

theorem evalCalls_sat : ∀ (n : Nat) (cs : List Call) (w : Nat → Bool), callsWf n cs = true →
    ∀ c ∈ cs, c.Holds (evalCalls w cs)
  | _, [], _, _, _, hc => absurd hc List.not_mem_nil
  | n, c :: cs, w, h, c', hc' => by
    simp only [callsWf, Bool.and_eq_true, beq_iff_eq, List.all_eq_true] at h
    obtain ⟨⟨hout, hins⟩, hrest⟩ := h
    simp only [evalCalls]
    rcases List.mem_cons.mp hc' with rfl | hmem
    · intro k hk
      have agree : ∀ l ∈ c'.ins, l.val (evalCalls (c'.assign w) cs) = l.val w := fun l hl =>
        l.val_below (hins l hl) fun i hi => by
          rw [evalCalls_below _ cs _ hrest i (by omega)]
          simp only [Call.assign, hout]
          rw [ite_eq_right_iff.mpr (fun h' => absurd h'.1 (by omega))]
      rw [callValue_congr _ agree, evalCalls_below _ cs _ hrest _ (by omega)]
      simp [Call.assign, hk]
    · exact evalCalls_sat _ cs _ hrest c' hmem

/-- **Evaluation satisfies a well-formed program**, and keeps the input bits. -/
theorem Prog.eval_sat (P : Prog) (hwf : P.Wf = true) (x : Nat → Bool) : P.Sat (P.eval x) :=
  evalCalls_sat P.inputs P.calls _ hwf

theorem Prog.eval_input (P : Prog) (hwf : P.Wf = true) (x : Nat → Bool) (i : Nat) (hi : i < P.inputs) :
    P.eval x i = x i := by
  simp only [Prog.eval]
  rw [evalCalls_below P.inputs P.calls _ hwf i hi]
  simp [hi]

/-! ## The builder -/

structure POut (α : Type) where
  val : α
  next : Nat
  calls : List Call

structure PB (α : Type) where
  run : Nat → POut α

instance : Monad PB where
  pure a := ⟨fun n => ⟨a, n, []⟩⟩
  bind m f := ⟨fun n =>
    let o := m.run n
    let o' := (f o.val).run o.next
    ⟨o'.val, o'.next, o.calls ++ o'.calls⟩⟩

theorem pbind_run {α β : Type} (m : PB α) (f : α → PB β) (n : Nat) :
    (m >>= f).run n = ⟨((f (m.run n).val).run (m.run n).next).val, ((f (m.run n).val).run (m.run n).next).next,
      (m.run n).calls ++ ((f (m.run n).val).run (m.run n).next).calls⟩ := rfl

/-- Call `C` on the forms `ins`; the result lists its outputs as wires. -/
def callP (name : String) (C : Circuit) (ins : List Lin) : PB (List Lin) :=
  ⟨fun n => ⟨(List.range C.outputs.length).map fun k => Lin.wire (n + k), n + C.outputs.length,
    [⟨name, C, ins, n⟩]⟩⟩

def PSound {α : Type} (act : PB α) (P : (Nat → Bool) → α → Prop) : Prop :=
  ∀ n w, (∀ c ∈ (act.run n).calls, c.Holds w) → P w (act.run n).val

theorem PSound.pure {α : Type} (a : α) {P : (Nat → Bool) → α → Prop} (h : ∀ w, P w a) :
    PSound (pure a : PB α) P := fun _ w _ => h w

theorem PSound.bind {α β : Type} {m : PB α} {f : α → PB β} {P : (Nat → Bool) → α → Prop}
    {Q : (Nat → Bool) → β → Prop} (hm : PSound m P)
    (hf : ∀ a, PSound (f a) fun w b => P w a → Q w b) : PSound (m >>= f) Q := by
  intro n w hall
  rw [pbind_run] at hall ⊢
  exact hf _ _ w (fun c hc => hall c (List.mem_append_right _ hc)) (hm n w fun c hc => hall c (List.mem_append_left _ hc))

theorem PSound.mono {α : Type} {m : PB α} {P Q : (Nat → Bool) → α → Prop} (hm : PSound m P)
    (h : ∀ w a, P w a → Q w a) : PSound m Q := fun n w hall => h _ _ (hm n w hall)

theorem PSound.call (name : String) (C : Circuit) (ins : List Lin) :
    PSound (callP name C ins) fun w outs => ∀ k,
      (outs.getD k (Lin.const false)).val w = callValue C ins w k := by
  intro n w hall k
  show (((List.range C.outputs.length).map fun j => Lin.wire (n + j)).getD k (Lin.const false)).val w = _
  by_cases hk : k < C.outputs.length
  · have := hall _ (List.mem_singleton_self _) k hk
    simp only [List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hk, Option.map_some,
      Option.getD_some, Lin.val_wire]
    exact this
  · rw [List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_eq_none (by simpa using Nat.le_of_not_lt hk)]
    simp only [callValue, List.getD_eq_getElem?_getD, List.getElem?_eq_none (Nat.le_of_not_lt hk),
      Option.map_none, Option.getD_none, Lin.val_const]

def program {α : Type} (inputs : Nat) (act : PB α) (outs : α → List Lin) : Prog :=
  let o := act.run inputs
  ⟨inputs, o.calls, outs o.val⟩

theorem PSound.program {α : Type} {act : PB α} {P : (Nat → Bool) → α → Prop} (h : PSound act P)
    (inputs : Nat) (outs : α → List Lin) (w : Nat → Bool) (hsat : (program inputs act outs).Sat w) :
    P w (act.run inputs).val := h inputs w hsat

/-! ## Well-formedness through the builder -/

theorem callsWf_append : ∀ (n : Nat) (l₁ l₂ : List Call),
    callsWf n (l₁ ++ l₂) = (callsWf n l₁ && callsWf (n + (l₁.map fun c => c.callee.outputs.length).sum) l₂)
  | _, [], _ => by simp [callsWf]
  | n, c :: l₁, l₂ => by
    simp only [List.cons_append, callsWf, callsWf_append _ l₁ l₂, Bool.and_assoc, List.map_cons, List.sum_cons]
    rw [Nat.add_assoc]

def PFresh {α : Type} (act : PB α) (k : Nat) (V : Nat → α → Prop) : Prop :=
  ∀ n, k ≤ n → callsWf n (act.run n).calls = true ∧
    (act.run n).next = n + ((act.run n).calls.map fun c => c.callee.outputs.length).sum ∧
    V (act.run n).next (act.run n).val

theorem PFresh.pure {α : Type} (a : α) {k : Nat} {V : Nat → α → Prop} (h : ∀ n, k ≤ n → V n a) :
    PFresh (pure a : PB α) k V := fun n hn => ⟨rfl, (Nat.add_zero n).symm, h n hn⟩

theorem PFresh.bind {α β : Type} {m : PB α} {f : α → PB β} {k : Nat} {V : Nat → α → Prop}
    {W : Nat → β → Prop} (hm : PFresh m k V) (hf : ∀ a n, k ≤ n → V n a → PFresh (f a) n W) :
    PFresh (m >>= f) k W := by
  intro n hn
  obtain ⟨h1, h2, h3⟩ := hm n hn
  have hk : k ≤ (m.run n).next := by omega
  obtain ⟨h4, h5, h6⟩ := hf _ _ hk h3 _ (Nat.le_refl _)
  rw [pbind_run]
  refine ⟨?_, ?_, h6⟩
  · rw [callsWf_append, h1, ← h2, h4]; rfl
  · simp only [List.map_append, List.sum_append]; omega

theorem PFresh.weaken {α : Type} {act : PB α} {k k' : Nat} {V : Nat → α → Prop} (h : PFresh act k V)
    (hk : k ≤ k') : PFresh act k' V := fun n hn => h n (Nat.le_trans hk hn)

theorem PFresh.mono {α : Type} {m : PB α} {k : Nat} {V W : Nat → α → Prop} (hm : PFresh m k V)
    (h : ∀ n a, V n a → W n a) : PFresh m k W := fun n hn =>
  let ⟨h1, h2, h3⟩ := hm n hn; ⟨h1, h2, h _ _ h3⟩

theorem PFresh.call (name : String) (C : Circuit) {ins : List Lin} {k : Nat}
    (hins : ∀ l ∈ ins, l.below k = true) :
    PFresh (callP name C ins) k fun n outs => ∀ o ∈ outs, o.below n = true := by
  intro n hn
  refine ⟨?_, by simp [callP], ?_⟩
  · simp only [callP, callsWf, beq_self_eq_true, Bool.true_and, List.all_eq_true, Bool.and_true]
    exact fun l hl => Lin.below_mono (hins l hl) hn
  · intro o ho
    change o ∈ (List.range C.outputs.length).map (fun j => Lin.wire (n + j)) at ho
    show o.below (n + C.outputs.length) = true
    simp only [List.mem_map, List.mem_range] at ho
    obtain ⟨j, hj, rfl⟩ := ho
    simp [Lin.below, Lin.wire]; omega

theorem PFresh.wf {α : Type} {act : PB α} {inputs : Nat} {V : Nat → α → Prop} (h : PFresh act inputs V)
    (outs : α → List Lin) : (program inputs act outs).Wf = true :=
  (h inputs (Nat.le_refl _)).1

/-! ## Text

`prog inputs I calls K outputs O`, then per call a line `NAME | C W... | C W... | ...` (the
callee's artifact name and its input forms; its outputs are the next wires), then one line per
output form. -/

def renderCall (c : Call) : String :=
  String.intercalate " | " (c.name :: c.ins.map renderLin)

def renderProg (P : Prog) : String :=
  let header := s!"prog inputs {P.inputs} calls {P.calls.length} outputs {P.outputs.length}"
  String.intercalate "\n" (header :: P.calls.map renderCall ++ P.outputs.map renderLin) ++ "\n"

end PqTlsn.Circuit.Prog
