/-! # `PqTlsn.Circuit.XorAnd` — circuits of AND constraints with XOR operands over `GF(2)`

A *row* names a committed wire `out` and three XOR forms `A, B, C` over committed wires, each
with a constant bit:

    w(out) = A(w) · B(w) + C(w)        over GF(2)

An assignment `w` of bits to wires satisfies a circuit when every row holds (`Sat`). This is
R1CS over `GF(2)` with one fresh wire per constraint: XOR, rotation, shift and copying cost
nothing (they are forms), and an AND costs one row. The coprocessor that checks it
(`crates/panzk-xorand` in dregg-winter-workshop, where this file comes from) runs one zero-check over the rows and one sumcheck over the table that
reduces the three forms to one claim on the committed bits. pqtlsn's secure-computation engines
evaluate the same rows as gates: each row is one AND of two XOR forms plus a third form.

This file is the generic part:

* `Lin`, `Row`, `Sat`: the relation the coprocessor checks.
* `B`: a builder (`StateM`) that allocates wires and appends rows, and `Sound`, a program logic
  for it: `Sound act P` says that on every state, if the rows of the final state hold under `w`
  then `P w` holds of the result. `Sound.bind` composes it.
* Words: `Word = Vector Lin 32` (bit `i` is the coefficient of `2^i`), `Denotes w x v` (the
  forms of `x` evaluate to the bits of `v : UInt32`), and the gadgets with their soundness:
  `xorW`, `rotrW`, `shrW`, `constW` (forms only), `andW` (32 rows), `addW` (31 rows, a carry
  chain in which the carries are not committed: `cin_i = x_i + y_i + z_i`).

* Evaluation: `Circuit.eval` assigns the rows in order, as `pqtlsn-mpc`'s loader does, and
  `Circuit.eval_sat` shows that on a well-formed circuit (`Circuit.Wf`: row `k` defines wire
  `inputs + k` and reads only wires below it) the evaluated assignment satisfies every row and
  keeps the inputs. A theorem about `Sat` is therefore a theorem about what the engines compute.

The circuits built on this are what `pqtlsn-circuit-emit` prints. -/

namespace PqTlsn.Circuit.XorAnd

set_option autoImplicit false

/-- An XOR form: a constant bit plus a list of wires. A wire listed twice cancels. -/
structure Lin where
  c : Bool
  ws : List Nat
  deriving DecidableEq, Repr, Inhabited

def Lin.val (w : Nat → Bool) (l : Lin) : Bool := l.ws.foldr (fun i acc => w i ^^ acc) l.c

def Lin.wire (i : Nat) : Lin := ⟨false, [i]⟩
def Lin.const (b : Bool) : Lin := ⟨b, []⟩
def Lin.add (l m : Lin) : Lin := ⟨l.c ^^ m.c, l.ws ++ m.ws⟩

theorem foldr_xor (w : Nat → Bool) (ws : List Nat) (c : Bool) :
    ws.foldr (fun i acc => w i ^^ acc) c = (ws.foldr (fun i acc => w i ^^ acc) false ^^ c) := by
  induction ws with
  | nil => simp
  | cons i ws ih => simp only [List.foldr_cons, ih, Bool.xor_assoc]

@[simp] theorem Lin.val_wire (w : Nat → Bool) (i : Nat) : (Lin.wire i).val w = w i := by
  simp [Lin.wire, Lin.val]

@[simp] theorem Lin.val_const (w : Nat → Bool) (b : Bool) : (Lin.const b).val w = b := by
  simp [Lin.const, Lin.val]

@[simp] theorem Lin.val_add (w : Nat → Bool) (l m : Lin) : (l.add m).val w = (l.val w ^^ m.val w) := by
  simp only [Lin.add, Lin.val, List.foldr_append]
  rw [foldr_xor w l.ws (List.foldr _ _ m.ws), foldr_xor w m.ws (l.c ^^ m.c), foldr_xor w l.ws l.c,
    foldr_xor w m.ws m.c]
  generalize List.foldr (fun i acc => w i ^^ acc) false l.ws = p
  generalize List.foldr (fun i acc => w i ^^ acc) false m.ws = q
  cases p <;> cases q <;> cases l.c <;> cases m.c <;> rfl

/-- One constraint: `w(out) = A(w) · B(w) + C(w)`. -/
structure Row where
  out : Nat
  a : Lin
  b : Lin
  c : Lin
  deriving DecidableEq, Repr

def Row.Holds (w : Nat → Bool) (r : Row) : Prop := w r.out = ((r.a.val w && r.b.val w) ^^ r.c.val w)

/-- A circuit: `inputs` input wires `0 .. inputs - 1`, its rows, and its output forms. -/
structure Circuit where
  inputs : Nat
  rows : List Row
  outputs : List Lin
  deriving Repr

/-- The relation the coprocessor checks: every row holds. -/
def Sat (C : Circuit) (w : Nat → Bool) : Prop := ∀ r ∈ C.rows, r.Holds w

/-! ## Evaluation in row order

`pqtlsn-mpc` evaluates a circuit by assigning its rows one after another. On a well-formed
circuit that assignment satisfies every row, so a theorem about every satisfying assignment is a
theorem about the evaluated one. -/

/-- Every wire of `l` is below `k`. -/
def Lin.below (k : Nat) (l : Lin) : Bool := l.ws.all fun i => decide (i < k)

/-- Starting at wire `n`, row `i` defines wire `n + i` and its forms read only wires below it. -/
def rowsWf : Nat → List Row → Bool
  | _, [] => true
  | n, r :: rs => (r.out == n && r.a.below n && r.b.below n && r.c.below n) && rowsWf (n + 1) rs

/-- The rows define the wires `inputs, inputs + 1, ..` in order, each from earlier wires only. -/
def Circuit.Wf (C : Circuit) : Bool := rowsWf C.inputs C.rows

def Row.eval (w : Nat → Bool) (r : Row) : Bool := (r.a.val w && r.b.val w) ^^ r.c.val w

/-- Assign the rows in order. -/
def evalRows : (Nat → Bool) → List Row → (Nat → Bool)
  | w, [] => w
  | w, r :: rs => evalRows (fun i => if i = r.out then r.eval w else w i) rs

/-- The assignment of every wire from the input bits `x` (wires at or above `inputs` start at
zero and are then assigned by the rows). -/
def Circuit.eval (C : Circuit) (x : Nat → Bool) : Nat → Bool :=
  evalRows (fun i => if i < C.inputs then x i else false) C.rows

theorem Lin.val_congr {w w' : Nat → Bool} (l : Lin) (h : ∀ i ∈ l.ws, w i = w' i) :
    l.val w = l.val w' := by
  obtain ⟨c, ws⟩ := l
  simp only [Lin.val] at h ⊢
  induction ws with
  | nil => rfl
  | cons i ws ih =>
    simp only [List.foldr_cons]
    rw [h i (List.mem_cons_self ..), ih fun j hj => h j (List.mem_cons_of_mem _ hj)]

theorem Lin.val_below {w w' : Nat → Bool} {k : Nat} (l : Lin) (hb : l.below k = true)
    (h : ∀ i, i < k → w i = w' i) : l.val w = l.val w' := by
  refine l.val_congr fun i hi => h i ?_
  simp only [Lin.below, List.all_eq_true, decide_eq_true_eq] at hb
  exact hb i hi

theorem evalRows_below : ∀ (n : Nat) (rs : List Row) (w : Nat → Bool), rowsWf n rs = true →
    ∀ i, i < n → evalRows w rs i = w i
  | _, [], _, _, _, _ => rfl
  | n, r :: rs, w, h, i, hi => by
    simp only [rowsWf, Bool.and_eq_true, beq_iff_eq] at h
    simp only [evalRows]
    rw [evalRows_below (n + 1) rs _ h.2 i (by omega)]
    have : i ≠ r.out := by rw [h.1.1.1.1]; omega
    simp [this]

theorem evalRows_sat : ∀ (n : Nat) (rs : List Row) (w : Nat → Bool), rowsWf n rs = true →
    ∀ r ∈ rs, r.Holds (evalRows w rs)
  | _, [], _, _, _, hr => absurd hr (List.not_mem_nil)
  | n, r :: rs, w, h, r', hr' => by
    simp only [rowsWf, Bool.and_eq_true, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨hout, ha⟩, hb⟩, hc⟩, hrest⟩ := h
    simp only [evalRows]
    rcases List.mem_cons.mp hr' with rfl | hmem
    · let w1 : Nat → Bool := fun i => if i = r'.out then r'.eval w else w i
      have agree : ∀ i, i < n → evalRows w1 rs i = w i := fun i hi => by
        rw [evalRows_below (n + 1) rs w1 hrest i (by omega)]
        have : i ≠ r'.out := by rw [hout]; omega
        simp [w1, this]
      have hself : evalRows w1 rs r'.out = r'.eval w := by
        rw [evalRows_below (n + 1) rs w1 hrest r'.out (by omega)]
        simp [w1]
      show evalRows w1 rs r'.out =
        ((r'.a.val (evalRows w1 rs) && r'.b.val (evalRows w1 rs)) ^^ r'.c.val (evalRows w1 rs))
      rw [hself, r'.a.val_below ha agree, r'.b.val_below hb agree, r'.c.val_below hc agree]
      rfl
    · exact evalRows_sat (n + 1) rs _ hrest r' hmem

/-- **Evaluation satisfies a well-formed circuit**, and keeps the input bits. -/
theorem Circuit.eval_sat (C : Circuit) (hwf : C.Wf = true) (x : Nat → Bool) : Sat C (C.eval x) :=
  evalRows_sat C.inputs C.rows _ hwf

theorem Circuit.eval_input (C : Circuit) (hwf : C.Wf = true) (x : Nat → Bool) (i : Nat)
    (hi : i < C.inputs) : C.eval x i = x i := by
  simp only [Circuit.eval]
  rw [evalRows_below C.inputs C.rows _ hwf i hi]
  simp [hi]

/-! ## The builder

`B α` allocates wires from a counter and appends rows; `bind` concatenates the rows of its two
halves, so a later action can never drop an earlier row. -/

structure Out (α : Type) where
  val : α
  next : Nat
  rows : List Row

structure B (α : Type) where
  run : Nat → Out α

instance : Monad B where
  pure a := ⟨fun n => ⟨a, n, []⟩⟩
  bind m f := ⟨fun n =>
    let o := m.run n
    let o' := (f o.val).run o.next
    ⟨o'.val, o'.next, o.rows ++ o'.rows⟩⟩

@[simp] theorem pure_run {α : Type} (a : α) (n : Nat) : (pure a : B α).run n = ⟨a, n, []⟩ := rfl

theorem bind_run {α β : Type} (m : B α) (f : α → B β) (n : Nat) :
    (m >>= f).run n = ⟨((f (m.run n).val).run (m.run n).next).val, ((f (m.run n).val).run (m.run n).next).next,
      (m.run n).rows ++ ((f (m.run n).val).run (m.run n).next).rows⟩ := rfl

/-- Append the row `out = A B + C` for a fresh wire `out` and return `out` as a form. -/
def emit (a b c : Lin) : B Lin := ⟨fun n => ⟨Lin.wire n, n + 1, [⟨n, a, b, c⟩]⟩⟩

/-- If the rows `act` appends hold under `w`, then `P w` holds of its result. -/
def Sound {α : Type} (act : B α) (P : (Nat → Bool) → α → Prop) : Prop :=
  ∀ n w, (∀ r ∈ (act.run n).rows, r.Holds w) → P w (act.run n).val

theorem Sound.pure {α : Type} (a : α) {P : (Nat → Bool) → α → Prop} (h : ∀ w, P w a) :
    Sound (pure a : B α) P := fun _ w _ => h w

theorem Sound.bind {α β : Type} {m : B α} {f : α → B β} {P : (Nat → Bool) → α → Prop}
    {Q : (Nat → Bool) → β → Prop} (hm : Sound m P)
    (hf : ∀ a, Sound (f a) fun w b => P w a → Q w b) : Sound (m >>= f) Q := by
  intro n w hall
  rw [bind_run] at hall ⊢
  have hP := hm n w fun r hr => hall r (List.mem_append_left _ hr)
  exact hf _ _ w (fun r hr => hall r (List.mem_append_right _ hr)) hP

theorem Sound.mono {α : Type} {m : B α} {P Q : (Nat → Bool) → α → Prop} (hm : Sound m P)
    (h : ∀ w a, P w a → Q w a) : Sound m Q := fun n w hall => h _ _ (hm n w hall)

theorem Sound.emit (a b c : Lin) :
    Sound (emit a b c) fun w o => o.val w = ((a.val w && b.val w) ^^ c.val w) := by
  intro n w hall
  have := hall ⟨n, a, b, c⟩ (List.mem_singleton_self _)
  show (Lin.wire n).val w = _
  simpa [Row.Holds] using this

/-- The circuit of `act` run from `inputs`, with output forms `outs` of its result. -/
def circuit {α : Type} (inputs : Nat) (act : B α) (outs : α → List Lin) : Circuit :=
  let o := act.run inputs
  ⟨inputs, o.rows, outs o.val⟩

/-- A satisfying assignment of the circuit of `act` satisfies the rows `act` appends. -/
theorem Sound.circuit {α : Type} {act : B α} {P : (Nat → Bool) → α → Prop} (h : Sound act P)
    (inputs : Nat) (outs : α → List Lin) (w : Nat → Bool) (hsat : Sat (circuit inputs act outs) w) :
    P w (act.run inputs).val := h inputs w hsat

/-! ## Words -/

/-- A 32-bit word of forms; entry `i` is bit `i` (least significant first). -/
abbrev Word := Vector Lin 32

/-- The forms of `x` evaluate to the bits of `v`. -/
def Denotes (w : Nat → Bool) (x : Word) (v : UInt32) : Prop :=
  ∀ (i : Nat) (h : i < 32), x[i].val w = v.toBitVec.getLsbD i

def xorW (x y : Word) : Word := Vector.ofFn fun i => x[i].add y[i]

theorem Denotes.xor {w : Nat → Bool} {x y : Word} {u v : UInt32} (hx : Denotes w x u)
    (hy : Denotes w y v) : Denotes w (xorW x y) (u ^^^ v) := by
  intro i h
  simp [xorW, hx i h, hy i h]

def constW (k : UInt32) : Word := Vector.ofFn fun i => Lin.const (k.toBitVec.getLsbD i)

theorem Denotes.const (w : Nat → Bool) (k : UInt32) : Denotes w (constW k) k := by
  intro i h
  simp [constW, BitVec.getLsbD_eq_getElem h]

/-- `x` rotated right by `r < 32`: bit `i` is bit `(i + r) % 32` of `x`. -/
def rotrW (x : Word) (r : Nat) : Word :=
  Vector.ofFn fun i => x[(i.val + r) % 32]'(Nat.mod_lt _ (by decide))

/-- `x` shifted right by `r`: bit `i` is bit `i + r`, or zero. -/
def shrW (x : Word) (r : Nat) : Word :=
  Vector.ofFn fun i => if h : i.val + r < 32 then x[i.val + r] else Lin.const false

/-- The word of input wires `base .. base + 31`. -/
def inputW (base : Nat) : Word := Vector.ofFn fun i => Lin.wire (base + i.val)

/-- A list of forms as a word (missing bits are zero). -/
def ofList (l : List Lin) : Word := Vector.ofFn fun i => l.getD i.val (Lin.const false)

@[simp] theorem ofList_get (l : List Lin) (i : Nat) (h : i < 32) :
    (ofList l)[i] = l.getD i (Lin.const false) := by
  simp [ofList]

/-- One AND row per bit `i ∈ is`. -/
def andL (x y : Word) : List (Fin 32) → B (List Lin)
  | [] => pure []
  | i :: is => do
    let o ← emit x[i] y[i] (Lin.const false)
    let os ← andL x y is
    pure (o :: os)

theorem andL_sound (x y : Word) (is : List (Fin 32)) :
    Sound (andL x y is) fun w l => ∀ (k : Nat) (h : k < is.length),
      (l.getD k (Lin.const false)).val w = (x[is[k]].val w && y[is[k]].val w) := by
  induction is with
  | nil => exact Sound.pure _ fun _ k h => absurd h (by simp)
  | cons i is ih =>
    refine Sound.bind (Sound.emit _ _ _) fun o => Sound.bind ih fun os => Sound.pure _ ?_
    intro w hos ho k hk
    cases k with
    | zero => simpa using ho
    | succ k => simpa using hos k (by simpa using hk)

/-- `x AND y`, one row per bit. -/
def andW (x y : Word) : B Word := do
  let l ← andL x y (List.finRange 32)
  pure (ofList l)

theorem Denotes.and {x y : Word} {u v : UInt32} :
    Sound (andW x y) fun w z => Denotes w x u → Denotes w y v → Denotes w z (u &&& v) := by
  refine Sound.bind (andL_sound x y _) fun l => Sound.pure _ ?_
  intro w hl hx hy i hi
  rw [ofList_get _ _ hi, hl i (by simpa using hi)]
  have hx' := hx i hi
  have hy' := hy i hi
  simp only [List.getElem_finRange, Fin.getElem_fin, Fin.val_cast] at hx' hy' ⊢
  rw [hx', hy', UInt32.toBitVec_and, BitVec.getLsbD_and]

/-! ## Rotations and shifts -/

theorem Denotes.rotr {w : Nat → Bool} {x : Word} {u : UInt32} (r : Nat) (hr : r < 32)
    (hx : Denotes w x u) : Denotes w (rotrW x r) (UInt32.ofBitVec (u.toBitVec.rotateRight r)) := by
  intro i hi
  simp only [rotrW, Vector.getElem_ofFn, BitVec.getLsbD_rotateRight]
  rw [hx _ (Nat.mod_lt _ (by decide)), Nat.mod_eq_of_lt hr]
  split
  · congr 1; omega
  · simp only [hi, decide_true, Bool.true_and]; congr 1; omega

theorem Denotes.shr {w : Nat → Bool} {x : Word} {u : UInt32} (r : Nat)
    (hx : Denotes w x u) : Denotes w (shrW x r) (UInt32.ofBitVec (u.toBitVec >>> r)) := by
  intro i hi
  simp only [shrW, Vector.getElem_ofFn, BitVec.getLsbD_ushiftRight]
  split
  · rw [hx _ (by omega), Nat.add_comm]
  · simp only [Lin.val_const]
    rw [BitVec.getLsbD_of_ge _ _ (by omega)]

theorem Denotes.input (w : Nat → Bool) (base : Nat) :
    Denotes w (inputW base) (UInt32.ofBitVec (BitVec.ofBoolListLE ((List.range 32).map fun i => w (base + i))
      |>.setWidth 32)) := by
  intro i hi
  simp only [inputW, Vector.getElem_ofFn, Lin.val_wire]
  rw [BitVec.getLsbD_setWidth, BitVec.getLsbD_ofBoolListLE]
  simp [hi]

/-! ## Addition modulo `2^m`

`z = x + y` (`m ≥ 2` bits) is committed as its `m` bits and nothing else. The carry into bit `i` is
the form `cin_i = x_i + y_i + z_i`, and `cin_0 = 0` is the row `z_0 = 0 · 0 + x_0 + y_0`. Bit `1`
is the row `z_1 = x_0 · y_0 + x_1 + y_1` (so a constant `y_0` folds its AND away). For
`i = 1 .. m - 2` the row of `z_{i+1}` is `cout_i = maj(x_i, y_i, cin_i)` written with the identity
`maj(x, y, c) = c + (x + c)(y + c)`:

    z_{i+1} = (y_i + z_i)(x_i + z_i) + x_{i+1} + y_{i+1} + x_i + y_i + z_i

since `x_i + cin_i = y_i + z_i`, `y_i + cin_i = x_i + z_i` and `cout_i = cin_{i+1}`. The carry
out of bit `m - 1` is discarded. `addW` is the 32-bit instance. -/

/-- The forms of `x` evaluate to the bits of `v`. -/
def DenN {m : Nat} (w : Nat → Bool) (x : Vector Lin m) (v : BitVec m) : Prop :=
  ∀ (i : Nat) (h : i < m), x[i].val w = v.getLsbD i

/-- The rows of bits `i + 1 .. m - 1` of `x + y`, given the form `zi` of bit `i`; the result
lists bits `i .. m - 1`. -/
def addL {m : Nat} (x y : Vector Lin m) (i : Nat) (zi : Lin) : B (List Lin) :=
  if h : i + 1 < m then do
    let z ← emit (y[i].add zi) (x[i].add zi) (x[i + 1].add (y[i + 1].add (x[i].add (y[i].add zi))))
    let rest ← addL x y (i + 1) z
    pure (zi :: rest)
  else pure [zi]
termination_by m - i

/-- `x + y` modulo `2^(n + 2)`: `n + 1` AND rows. -/
def addN {n : Nat} (x y : Vector Lin (n + 2)) : B (Vector Lin (n + 2)) := do
  let z0 ← emit (Lin.const false) (Lin.const false) (x[0].add y[0])
  let z1 ← emit x[0] y[0] (x[1].add y[1])
  let l ← addL x y 1 z1
  pure (Vector.ofFn fun i => (z0 :: l).getD i.val (Lin.const false))

/-- Addition modulo `2^32`: 31 AND rows. -/
def addW (x y : Word) : B Word := addN (n := 30) x y

theorem maj_step (a b c a' b' : Bool) :
    (((b ^^ (a ^^ (b ^^ c))) && (a ^^ (a ^^ (b ^^ c)))) ^^ (a' ^^ (b' ^^ (a ^^ (b ^^ (a ^^ (b ^^ c))))))) =
      (a' ^^ (b' ^^ Bool.atLeastTwo a b c)) := by
  cases a <;> cases b <;> cases c <;> cases a' <;> cases b' <;> rfl

theorem addL_sound {m : Nat} (x y : Vector Lin m) (X Y : BitVec m) (i : Nat) (hi : i < m) (zi : Lin) :
    Sound (addL x y i zi) fun w l =>
      (∀ (k : Nat) (hk : k < m), x[k].val w = X.getLsbD k) →
      (∀ (k : Nat) (hk : k < m), y[k].val w = Y.getLsbD k) →
      zi.val w = (X.getLsbD i ^^ (Y.getLsbD i ^^ BitVec.carry i X Y false)) →
      ∀ k, i ≤ k → k < m → (l.getD (k - i) (Lin.const false)).val w = (X + Y).getLsbD k := by
  unfold addL
  split
  · rename_i h
    refine Sound.bind (Sound.emit _ _ _) fun z => Sound.bind (addL_sound x y X Y (i + 1) h z) fun rest =>
      Sound.pure _ ?_
    intro w hrest hz hx hy hzi k hik hk
    by_cases hki : k = i
    · subst hki
      simpa [BitVec.getLsbD_add hk] using hzi
    · have hk' : k - i = (k - (i + 1)) + 1 := by omega
      rw [hk', List.getD_cons_succ]
      refine hrest hx hy ?_ k (by omega) hk
      rw [hz, BitVec.carry_succ]
      simp only [Lin.val_add, hx i hi, hy i hi, hx (i + 1) h, hy (i + 1) h, hzi]
      exact maj_step _ _ _ _ _
  · rename_i h
    refine Sound.pure _ ?_
    intro w hx hy hzi k hik hk
    have : k = i := by omega
    subst this
    simpa [BitVec.getLsbD_add hk] using hzi
termination_by m - i

theorem addN_sound {n : Nat} {x y : Vector Lin (n + 2)} {X Y : BitVec (n + 2)} :
    Sound (addN x y) fun w z => DenN w x X → DenN w y Y → DenN w z (X + Y) := by
  refine Sound.bind (Sound.emit _ _ _) fun z0 => Sound.bind (Sound.emit _ _ _) fun z1 =>
    Sound.bind (addL_sound x y X Y 1 (by omega) z1) fun l => Sound.pure _ ?_
  intro w hl hz1 hz0 hx hy i hi
  rw [Vector.getElem_ofFn]
  cases i with
  | zero =>
    simp only [List.getD_cons_zero, hz0, Lin.val_const, Bool.false_and, Bool.false_xor, Lin.val_add,
      hx 0 (by omega), hy 0 (by omega), BitVec.getLsbD_add (show 0 < n + 2 by omega), BitVec.carry_zero,
      Bool.xor_false]
  | succ i =>
    rw [List.getD_cons_succ]
    have := hl hx hy (by
      rw [hz1, BitVec.carry_succ, BitVec.carry_zero]
      simp only [Lin.val_add, hx 0 (by omega), hy 0 (by omega), hx 1 (by omega), hy 1 (by omega)]
      cases X.getLsbD 0 <;> cases Y.getLsbD 0 <;> cases X.getLsbD 1 <;>
        cases Y.getLsbD 1 <;> rfl) (i + 1) (by omega) hi
    simpa using this

theorem Denotes.add {x y : Word} {u v : UInt32} :
    Sound (addW x y) fun w z => Denotes w x u → Denotes w y v → Denotes w z (u + v) :=
  (addN_sound (n := 30) (X := u.toBitVec) (Y := v.toBitVec)).mono fun w z h hx hy i hi => by
    rw [UInt32.toBitVec_add]; exact h hx hy i hi

/-! ## Well-formedness through the builder

`Fresh act k V`: run from any counter `n ≥ k` (every form `act` was given reads wires below `k`),
`act` appends rows that define exactly the wires `n .. next - 1`, each from earlier wires only, and
its result satisfies `V next`. It composes like `Sound`, and gives `Circuit.Wf` of `circuit`. -/

theorem rowsWf_append : ∀ (n : Nat) (l₁ l₂ : List Row),
    rowsWf n (l₁ ++ l₂) = (rowsWf n l₁ && rowsWf (n + l₁.length) l₂)
  | _, [], _ => by simp [rowsWf]
  | n, r :: l₁, l₂ => by
    simp only [List.cons_append, rowsWf, rowsWf_append (n + 1) l₁ l₂, Bool.and_assoc, List.length_cons]
    rw [show n + 1 + l₁.length = n + (l₁.length + 1) by omega]

theorem Lin.below_mono {l : Lin} {k k' : Nat} (h : l.below k = true) (hk : k ≤ k') :
    l.below k' = true := by
  simp only [Lin.below, List.all_eq_true, decide_eq_true_eq] at h ⊢
  exact fun i hi => Nat.lt_of_lt_of_le (h i hi) hk

def Fresh {α : Type} (act : B α) (k : Nat) (V : Nat → α → Prop) : Prop :=
  ∀ n, k ≤ n → rowsWf n (act.run n).rows = true ∧
    (act.run n).next = n + (act.run n).rows.length ∧ V (act.run n).next (act.run n).val

theorem Fresh.pure {α : Type} (a : α) {k : Nat} {V : Nat → α → Prop} (h : ∀ n, k ≤ n → V n a) :
    Fresh (pure a : B α) k V := fun n hn => ⟨rfl, by simp, h n hn⟩

theorem Fresh.bind {α β : Type} {m : B α} {f : α → B β} {k : Nat} {V : Nat → α → Prop}
    {W : Nat → β → Prop} (hm : Fresh m k V) (hf : ∀ a n, k ≤ n → V n a → Fresh (f a) n W) :
    Fresh (m >>= f) k W := by
  intro n hn
  obtain ⟨h1, h2, h3⟩ := hm n hn
  have hk : k ≤ (m.run n).next := by omega
  obtain ⟨h4, h5, h6⟩ := hf _ _ hk h3 _ (Nat.le_refl _)
  rw [bind_run]
  refine ⟨?_, ?_, h6⟩
  · rw [rowsWf_append, h1, ← h2, h4]; rfl
  · simp only [List.length_append]; omega

theorem Fresh.mono {α : Type} {m : B α} {k : Nat} {V W : Nat → α → Prop} (hm : Fresh m k V)
    (h : ∀ n a, V n a → W n a) : Fresh m k W := fun n hn =>
  let ⟨h1, h2, h3⟩ := hm n hn; ⟨h1, h2, h _ _ h3⟩

theorem fresh_emit {a b c : Lin} {k : Nat} (ha : a.below k = true) (hb : b.below k = true)
    (hc : c.below k = true) : Fresh (emit a b c) k fun n o => o.below n = true := by
  intro n hn
  refine ⟨?_, rfl, ?_⟩
  · simp [emit, rowsWf, Lin.below_mono ha hn, Lin.below_mono hb hn, Lin.below_mono hc hn]
  · simp [emit, Lin.below, Lin.wire]

/-- The circuit of an action that is `Fresh` from its input count is well-formed. -/
theorem Fresh.wf {α : Type} {act : B α} {inputs : Nat} {V : Nat → α → Prop} (h : Fresh act inputs V)
    (outs : α → List Lin) : (circuit inputs act outs).Wf = true :=
  (h inputs (Nat.le_refl _)).1

/-- Every bit of `x` reads wires below `k`. -/
def WordBelow (k : Nat) (x : Word) : Prop := ∀ (i : Nat) (h : i < 32), x[i].below k = true

theorem WordBelow.mono {k k' : Nat} {x : Word} (h : WordBelow k x) (hk : k ≤ k') : WordBelow k' x :=
  fun i hi => Lin.below_mono (h i hi) hk

theorem Lin.below_add {l m : Lin} {k : Nat} (hl : l.below k = true) (hm : m.below k = true) :
    (l.add m).below k = true := by
  simp only [Lin.below, Lin.add, List.all_append, Bool.and_eq_true] at hl hm ⊢
  exact ⟨hl, hm⟩

@[simp] theorem Lin.below_const (b : Bool) (k : Nat) : (Lin.const b).below k = true := rfl

theorem WordBelow.xor {k : Nat} {x y : Word} (hx : WordBelow k x) (hy : WordBelow k y) :
    WordBelow k (xorW x y) := fun i hi => by
  simp only [xorW, Vector.getElem_ofFn]; exact Lin.below_add (hx i hi) (hy i hi)

theorem WordBelow.const (k : Nat) (c : UInt32) : WordBelow k (constW c) := fun i hi => by
  simp [constW]

theorem WordBelow.rotr {k : Nat} {x : Word} (hx : WordBelow k x) (r : Nat) : WordBelow k (rotrW x r) :=
  fun i hi => by simp only [rotrW, Vector.getElem_ofFn]; exact hx _ _

theorem WordBelow.shr {k : Nat} {x : Word} (hx : WordBelow k x) (r : Nat) : WordBelow k (shrW x r) :=
  fun i hi => by
    simp only [shrW, Vector.getElem_ofFn]
    split
    · exact hx _ _
    · rfl

theorem WordBelow.ofList {k : Nat} {l : List Lin} (h : ∀ x ∈ l, x.below k = true) :
    WordBelow k (ofList l) := fun i hi => by
  rw [ofList_get _ _ hi]
  simp only [List.getD_eq_getElem?_getD]
  cases hg : l[i]? with
  | none => rfl
  | some x => exact h x (List.mem_of_getElem? hg)

theorem fresh_andL (x y : Word) (k : Nat) (hx : WordBelow k x) (hy : WordBelow k y) :
    ∀ is : List (Fin 32), Fresh (andL x y is) k fun n l => ∀ o ∈ l, o.below n = true
  | [] => Fresh.pure _ fun _ _ o ho => absurd ho List.not_mem_nil
  | i :: is => by
    refine Fresh.bind (fresh_emit (hx i i.2) (hy i i.2) rfl) fun o n hkn ho => ?_
    refine Fresh.bind (fresh_andL x y n (hx.mono hkn) (hy.mono hkn) is) fun os n' hnn' hos => ?_
    refine Fresh.pure _ fun n'' hn'' o' ho' => ?_
    rcases List.mem_cons.mp ho' with rfl | hm
    · exact Lin.below_mono ho (by omega)
    · exact Lin.below_mono (hos o' hm) hn''

theorem fresh_andW {x y : Word} {k : Nat} (hx : WordBelow k x) (hy : WordBelow k y) :
    Fresh (andW x y) k fun n z => WordBelow n z :=
  Fresh.bind (fresh_andL x y k hx hy _) fun _ _ _ hl =>
    Fresh.pure _ fun _ hn => WordBelow.ofList fun o ho => Lin.below_mono (hl o ho) hn

/-- Every form of `x` reads wires below `k`. -/
def VBelow {m : Nat} (k : Nat) (x : Vector Lin m) : Prop := ∀ (i : Nat) (h : i < m), x[i].below k = true

theorem VBelow.mono {m k k' : Nat} {x : Vector Lin m} (h : VBelow k x) (hk : k ≤ k') : VBelow k' x :=
  fun i hi => Lin.below_mono (h i hi) hk

theorem fresh_addL {m : Nat} (x y : Vector Lin m) (i : Nat) (zi : Lin) (k : Nat) (hx : VBelow k x)
    (hy : VBelow k y) (hz : zi.below k = true) :
    Fresh (addL x y i zi) k fun n l => ∀ o ∈ l, o.below n = true := by
  unfold addL
  split
  · rename_i h
    have hxi := hx i (by omega)
    have hyi := hy i (by omega)
    refine Fresh.bind (fresh_emit (Lin.below_add hyi hz) (Lin.below_add hxi hz)
      (Lin.below_add (hx (i + 1) h) (Lin.below_add (hy (i + 1) h) (Lin.below_add hxi (Lin.below_add hyi hz)))))
      fun z n hkn hzn => ?_
    refine Fresh.bind (fresh_addL x y (i + 1) z n (hx.mono hkn) (hy.mono hkn) hzn) fun rest n' hnn' hrest => ?_
    refine Fresh.pure _ fun n'' hn'' o ho => ?_
    rcases List.mem_cons.mp ho with rfl | hm
    · exact Lin.below_mono hz (by omega)
    · exact Lin.below_mono (hrest o hm) hn''
  · exact Fresh.pure _ fun n hn o ho => by
      rcases List.mem_singleton.mp ho with rfl; exact Lin.below_mono hz hn
termination_by m - i

theorem fresh_addN {n : Nat} {x y : Vector Lin (n + 2)} {k : Nat} (hx : VBelow k x) (hy : VBelow k y) :
    Fresh (addN x y) k fun m z => VBelow m z :=
  Fresh.bind (fresh_emit rfl rfl (Lin.below_add (hx 0 (by omega)) (hy 0 (by omega)))) fun z0 n hkn hz0 =>
  Fresh.bind (fresh_emit (Lin.below_mono (hx 0 (by omega)) hkn) (Lin.below_mono (hy 0 (by omega)) hkn)
    (Lin.below_add (Lin.below_mono (hx 1 (by omega)) hkn) (Lin.below_mono (hy 1 (by omega)) hkn)))
    fun z1 n' hnn' hz1 =>
    Fresh.bind (fresh_addL x y 1 z1 n' ((hx.mono hkn).mono hnn') ((hy.mono hkn).mono hnn') hz1)
      fun l n'' hn'' hl =>
      Fresh.pure _ fun m hm i hi => by
        simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
        cases hg : (z0 :: l)[i]? with
        | none => rfl
        | some o =>
          rcases List.mem_cons.mp (List.mem_of_getElem? hg) with rfl | ho
          · exact Lin.below_mono hz0 (by omega)
          · exact Lin.below_mono (hl o ho) hm

theorem fresh_addW {x y : Word} {k : Nat} (hx : WordBelow k x) (hy : WordBelow k y) :
    Fresh (addW x y) k fun n z => WordBelow n z :=
  fresh_addN (n := 30) hx hy

theorem WordBelow.input {k base : Nat} (h : base + 32 ≤ k) : WordBelow k (inputW base) := fun i hi => by
  simp [inputW, Lin.below, Lin.wire]; omega

/-! ## Repetition

`forB f as` runs `f` on each element of `as` in order and lists the results. -/

def forB {α β : Type} (f : α → B β) : List α → B (List β)
  | [] => pure []
  | a :: as => do
    let b ← f a
    let bs ← forB f as
    pure (b :: bs)

theorem Sound.forB {α β : Type} (f : α → B β) (P : α → (Nat → Bool) → β → Prop)
    (hf : ∀ a, Sound (f a) (P a)) : ∀ as : List α, Sound (forB f as) fun w l =>
      l.length = as.length ∧ ∀ (k : Nat) (hk : k < as.length) (d : β), P as[k] w (l.getD k d)
  | [] => Sound.pure _ fun _ => ⟨rfl, fun _ hk => absurd hk (Nat.not_lt_zero _)⟩
  | a :: as => by
    refine Sound.bind (hf a) fun b => Sound.bind (Sound.forB f P hf as) fun bs => Sound.pure _ ?_
    intro w hbs hb
    refine ⟨by simp [hbs.1], fun k hk d => ?_⟩
    cases k with
    | zero => simpa using hb
    | succ k => simpa using hbs.2 k (by simpa using hk) d

theorem Fresh.weaken {α : Type} {act : B α} {k k' : Nat} {V : Nat → α → Prop} (h : Fresh act k V)
    (hk : k ≤ k') : Fresh act k' V := fun n hn => h n (Nat.le_trans hk hn)

theorem fresh_forB {α β : Type} (f : α → B β) {k : Nat} (V : Nat → β → Prop)
    (hV : ∀ n n' b, n ≤ n' → V n b → V n' b) (hf : ∀ a, Fresh (f a) k V) :
    ∀ as : List α, Fresh (forB f as) k fun n l => ∀ b ∈ l, V n b
  | [] => Fresh.pure _ fun _ _ _ hb => absurd hb List.not_mem_nil
  | a :: as => by
    refine Fresh.bind (hf a) fun b n hkn hb => ?_
    refine Fresh.bind ((fresh_forB f V hV hf as).weaken hkn) fun bs n' hnn' hbs => ?_
    refine Fresh.pure _ fun n'' hn'' b' hb' => ?_
    rcases List.mem_cons.mp hb' with rfl | hm
    · exact hV _ _ _ (by omega) hb
    · exact hV _ _ _ hn'' (hbs b' hm)

/-- Bit `j` of entry `i` of a list of `n`-bit vectors, read from their concatenation. -/
theorem flatMap_getD_vec {n : Nat} (l : List (Vector Lin n)) (d : Vector Lin n)
    (hd : ∀ (j : Nat) (h : j < n), d[j] = Lin.const false) (i j : Nat) (hj : j < n) :
    (l.flatMap fun x => x.toList).getD (n * i + j) (Lin.const false) = (l.getD i d)[j] := by
  induction l generalizing i with
  | nil => simp [hd j hj]
  | cons x l ih =>
    rw [List.flatMap_cons]
    cases i with
    | zero =>
      simp only [List.getD_eq_getElem?_getD, Nat.mul_zero, Nat.zero_add,
        List.getElem?_append_left (show j < x.toList.length by simpa using hj)]
      simp [hj]
    | succ i =>
      simp only [List.getD_eq_getElem?_getD, List.getElem?_append_right
        (show x.toList.length ≤ n * (i + 1) + j by simp; rw [Nat.mul_succ]; omega)]
      have := ih i
      simp only [List.getD_eq_getElem?_getD] at this
      rw [show n * (i + 1) + j - x.toList.length = n * i + j by simp; rw [Nat.mul_succ]; omega, this]
      simp

/-! ## Committing forms

`commitV x` gives each form of `x` its own wire by a linear row `0 · 0 + x_j`: no AND, and later
forms read one wire instead of repeating `x_j`. -/

def commitV {n : Nat} (x : Vector Lin n) : B (Vector Lin n) := do
  let l ← forB (fun j : Fin n => emit (Lin.const false) (Lin.const false) x[j]) (List.finRange n)
  pure (Vector.ofFn fun j => l.getD j.val (Lin.const false))

theorem commitV_sound {n : Nat} (x : Vector Lin n) :
    Sound (commitV x) fun w y => ∀ (j : Nat) (h : j < n), y[j].val w = x[j].val w := by
  unfold commitV
  refine Sound.bind (Sound.forB _ (fun (j : Fin n) w o => o.val w = x[j].val w)
    (fun j => (Sound.emit _ _ _).mono fun w o h => by simpa using h) _) fun l => Sound.pure _ ?_
  intro w hl j hj
  simp only [Vector.getElem_ofFn]
  have := hl.2 j (by simpa using hj) (Lin.const false)
  simpa using this

theorem fresh_commitV {n k : Nat} {x : Vector Lin n} (hx : ∀ (j : Nat) (h : j < n), x[j].below k = true) :
    Fresh (commitV x) k fun m y => ∀ (j : Nat) (h : j < n), y[j].below m = true := by
  unfold commitV
  refine Fresh.bind (fresh_forB _ (fun m o => o.below m = true) (fun _ _ _ h hb => Lin.below_mono hb h)
    (fun (j : Fin n) => fresh_emit rfl rfl (hx j j.2)) _) fun l m _ hl => Fresh.pure _ fun m' hm' j hj => ?_
  simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
  cases hg : l[j]? with
  | none => rfl
  | some o => exact Lin.below_mono (hl o (List.mem_of_getElem? hg)) hm'

/-! ## Normal forms

`Lin.norm` cancels wires listed twice, so an evaluator that XORs the listed wires one by one
never builds a form that is syntactically non-constant but semantically constant. Emitted
circuits are normalised (`Circuit.norm`); normalising changes neither `Sat` nor `eval` nor
well-formedness. -/

/-- Add `i` to a set of wires kept as a list: remove it if present, else prepend it. -/
def toggle (i : Nat) (acc : List Nat) : List Nat := if i ∈ acc then acc.erase i else i :: acc

def Lin.norm (l : Lin) : Lin := ⟨l.c, l.ws.foldr toggle []⟩

def xorVal (w : Nat → Bool) (ws : List Nat) : Bool := ws.foldr (fun i acc => w i ^^ acc) false

theorem xorVal_erase (w : Nat → Bool) (i : Nat) : ∀ (ws : List Nat), i ∈ ws →
    xorVal w ws = (w i ^^ xorVal w (ws.erase i))
  | [], h => absurd h List.not_mem_nil
  | j :: ws, h => by
    by_cases hij : j = i
    · subst hij; simp [xorVal]
    · have hi : i ∈ ws := by
        rcases List.mem_cons.mp h with h | h
        · exact absurd h.symm hij
        · exact h
      have hne : (j == i) = false := by simpa using hij
      have ih := xorVal_erase w i ws hi
      rw [List.erase_cons, hne]
      simp only [Bool.false_eq_true, ↓reduceIte]
      simp only [xorVal, List.foldr_cons] at ih ⊢
      rw [ih]
      cases w i <;> cases w j <;> simp

theorem xorVal_toggle (w : Nat → Bool) (i : Nat) (acc : List Nat) :
    xorVal w (toggle i acc) = (w i ^^ xorVal w acc) := by
  unfold toggle
  split
  · rename_i h
    rw [xorVal_erase w i acc h]
    cases w i <;> simp
  · simp [xorVal]

theorem xorVal_norm (w : Nat → Bool) : ∀ (ws : List Nat), xorVal w (ws.foldr toggle []) = xorVal w ws
  | [] => rfl
  | i :: ws => by
    rw [List.foldr_cons, xorVal_toggle, xorVal_norm w ws]; rfl

@[simp] theorem Lin.val_norm (w : Nat → Bool) (l : Lin) : l.norm.val w = l.val w := by
  simp only [Lin.norm, Lin.val]
  rw [foldr_xor, foldr_xor w l.ws]
  exact congrArg (· ^^ l.c) (xorVal_norm w l.ws)

theorem mem_toggle {j i : Nat} {acc : List Nat} (h : j ∈ toggle i acc) : j = i ∨ j ∈ acc := by
  unfold toggle at h
  split at h
  · exact Or.inr (List.mem_of_mem_erase h)
  · exact List.mem_cons.mp h

theorem mem_norm {j : Nat} : ∀ {ws : List Nat}, j ∈ ws.foldr toggle [] → j ∈ ws
  | [], h => h
  | i :: ws, h => by
    rw [List.foldr_cons] at h
    rcases mem_toggle h with rfl | h
    · exact List.mem_cons_self ..
    · exact List.mem_cons_of_mem _ (mem_norm h)

theorem Lin.below_norm {l : Lin} {k : Nat} (h : l.below k = true) : l.norm.below k = true := by
  simp only [Lin.below, Lin.norm, List.all_eq_true, decide_eq_true_eq] at h ⊢
  exact fun i hi => h i (mem_norm hi)

def Row.norm (r : Row) : Row := ⟨r.out, r.a.norm, r.b.norm, r.c.norm⟩

def Circuit.norm (C : Circuit) : Circuit := ⟨C.inputs, C.rows.map Row.norm, C.outputs.map Lin.norm⟩

theorem Row.holds_norm (w : Nat → Bool) (r : Row) : r.norm.Holds w ↔ r.Holds w := by
  simp [Row.norm, Row.Holds]

theorem Circuit.sat_norm (C : Circuit) (w : Nat → Bool) : Sat C.norm w ↔ Sat C w := by
  simp only [Sat, Circuit.norm, List.mem_map, forall_exists_index, and_imp, forall_apply_eq_imp_iff₂,
    Row.holds_norm]

theorem rowsWf_norm : ∀ (n : Nat) (rs : List Row), rowsWf n rs = true → rowsWf n (rs.map Row.norm) = true
  | _, [], _ => rfl
  | n, r :: rs, h => by
    simp only [rowsWf, Bool.and_eq_true, List.map_cons] at h ⊢
    exact ⟨⟨⟨⟨h.1.1.1.1, Lin.below_norm h.1.1.1.2⟩, Lin.below_norm h.1.1.2⟩, Lin.below_norm h.1.2⟩,
      rowsWf_norm (n + 1) rs h.2⟩

theorem Circuit.wf_norm {C : Circuit} (h : C.Wf = true) : C.norm.Wf = true := rowsWf_norm _ _ h

theorem evalRows_norm : ∀ (w : Nat → Bool) (rs : List Row), evalRows w (rs.map Row.norm) = evalRows w rs
  | _, [] => rfl
  | w, r :: rs => by
    simp only [List.map_cons, evalRows]
    have : (fun i => if i = r.norm.out then r.norm.eval w else w i) =
        (fun i => if i = r.out then r.eval w else w i) := by
      funext i; simp [Row.norm, Row.eval]
    rw [this, evalRows_norm _ rs]

theorem Circuit.eval_norm (C : Circuit) (x : Nat → Bool) : C.norm.eval x = C.eval x := by
  simp only [Circuit.eval, Circuit.norm]; exact evalRows_norm _ _

theorem Circuit.output_norm (C : Circuit) (k : Nat) (w : Nat → Bool) :
    (C.norm.outputs.getD k (Lin.const false)).val w = (C.outputs.getD k (Lin.const false)).val w := by
  simp only [Circuit.norm, List.getD_eq_getElem?_getD, List.getElem?_map]
  cases C.outputs[k]? with
  | none => rfl
  | some l => exact Lin.val_norm w l

/-! ## Text

The format `pqtlsn-mpc`'s loader (`crates/pqtlsn-mpc/src/xorand.rs`) parses: a header `xorand inputs I rows R outputs O`, one line
`OUT | C W... | C W... | C W...` per row (each form its constant bit, then its wires), and one
line per output form. -/

def renderLin (l : Lin) : String :=
  String.intercalate " " ((if l.c then "1" else "0") :: l.ws.map toString)

def renderRow (r : Row) : String :=
  s!"{r.out} | {renderLin r.a} | {renderLin r.b} | {renderLin r.c}"

def renderCircuit (C : Circuit) : String :=
  let header := s!"xorand inputs {C.inputs} rows {C.rows.length} outputs {C.outputs.length}"
  String.intercalate "\n" (header :: C.rows.map renderRow ++ C.outputs.map renderLin) ++ "\n"

end PqTlsn.Circuit.XorAnd
