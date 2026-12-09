import PqTlsn.Circuit.Prog

/-! # `PqTlsn.Circuit.Text` — the artifact format, printed and parsed back

The text `pqtlsn-mpc` loads (`crates/pqtlsn-mpc/src/xorand.rs`):

    xorand inputs I rows R outputs O
    OUT | C W... | C W... | C W...        (R lines: the row  w(OUT) = A(w) B(w) + C(w))
    C W...                                (O lines: the output forms)

and for programs `prog inputs I calls K outputs O`, then one line `NAME | C W... | ...` per call
(the callee's name, then its input forms) and one line per output form. A form is its constant
bit `0`/`1`, then ` W` for each wire, in decimal.

`renderCircuit`/`renderProg` print; `parseCircuit`/`parseProg` read back.
`parse_renderCircuit : parseCircuit (renderCircuit C) = some C` and
`parse_renderProg : parseProg (renderProg P) = some (skeleton P)` (for call names without a space
or newline) say that the text determines the circuit (resp. the program's calls by name) the
theorems are about; the emitter's `check` mode parses each committed file and compares. -/

namespace PqTlsn.Circuit.Text

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog

set_option autoImplicit false

deriving instance DecidableEq for Circuit

/-! ## Decimal numerals -/

def digitChar (d : Nat) : Char := Char.ofNat (48 + d)

/-- The decimal digits of `n`, most significant first. -/
def dec (n : Nat) : List Char := if n < 10 then [digitChar n] else dec (n / 10) ++ [digitChar (n % 10)]
termination_by n
decreasing_by omega

theorem digitChar_ok : ∀ d, d < 10 → (digitChar d).isDigit = true ∧ (digitChar d).toNat - 48 = d := by decide

/-- Read decimal digits onto `acc`; stop at the first non-digit. -/
def readDigits : Nat → List Char → Nat × List Char
  | acc, [] => (acc, [])
  | acc, c :: cs => if c.isDigit then readDigits (10 * acc + (c.toNat - 48)) cs else (acc, c :: cs)

theorem readDigits_length : ∀ (acc : Nat) (cs : List Char), (readDigits acc cs).2.length ≤ cs.length
  | _, [] => by simp [readDigits]
  | acc, c :: cs => by
    unfold readDigits; split
    · exact Nat.le_succ_of_le (readDigits_length _ cs)
    · simp

theorem dec_lt (n : Nat) (h : n < 10) : dec n = [digitChar n] := by rw [dec]; simp [h]
theorem dec_ge (n : Nat) (h : ¬ n < 10) : dec n = dec (n / 10) ++ [digitChar (n % 10)] := by rw [dec]; simp [h]

theorem readDigits_dec (n : Nat) : ∀ (acc : Nat) (rest : List Char),
    readDigits acc (dec n ++ rest) = readDigits (acc * 10 ^ (dec n).length + n) rest := by
  induction n using Nat.strongRecOn with
  | _ n ih =>
  intro acc rest
  by_cases h : n < 10
  · rw [dec_lt n h]
    have ⟨h1, h2⟩ := digitChar_ok n h
    simp only [List.cons_append, List.nil_append, readDigits, h1, ite_true, h2, List.length_singleton, Nat.pow_one]
    rw [Nat.mul_comm]
  · have ⟨h1, h2⟩ := digitChar_ok (n % 10) (Nat.mod_lt _ (by decide))
    rw [dec_ge n h, List.append_assoc, List.singleton_append, ih (n / 10) (by omega)]
    simp only [readDigits, h1, ite_true, h2, List.length_append, List.length_singleton, Nat.pow_succ]
    congr 1
    rw [← Nat.mul_assoc]
    generalize acc * 10 ^ (dec (n / 10)).length = Y
    have := Nat.div_add_mod n 10
    omega

theorem dec_cons (n : Nat) : ∃ d ds, dec n = d :: ds ∧ d.isDigit = true := by
  induction n using Nat.strongRecOn with
  | _ n ih =>
  by_cases h : n < 10
  · exact ⟨_, _, dec_lt n h, (digitChar_ok n h).1⟩
  · obtain ⟨d, ds, hd, hdig⟩ := ih (n / 10) (by omega)
    exact ⟨d, ds ++ [digitChar (n % 10)], by rw [dec_ge n h, hd]; rfl, hdig⟩

/-- What may follow a number or a form: the end, a newline, or ` |`. -/
def Follow (rest : List Char) : Prop := rest = [] ∨ (∃ t, rest = '\n' :: t) ∨ (∃ t, rest = ' ' :: '|' :: t)

theorem readDigits_follow (v : Nat) (rest : List Char) (h : Follow rest) : readDigits v rest = (v, rest) := by
  rcases h with rfl | ⟨t, rfl⟩ | ⟨t, rfl⟩ <;> simp [readDigits] <;> decide

theorem readDigits_dec_of (n : Nat) (rest : List Char) (h : readDigits n rest = (n, rest)) :
    readDigits 0 (dec n ++ rest) = (n, rest) := by
  rw [readDigits_dec]; simpa using h

/-- A number: at least one digit. -/
def readNat : List Char → Option (Nat × List Char)
  | c :: cs => if c.isDigit then some (readDigits 0 (c :: cs)) else none
  | [] => none

theorem readNat_dec (n : Nat) (rest : List Char) (h : readDigits n rest = (n, rest)) :
    readNat (dec n ++ rest) = some (n, rest) := by
  obtain ⟨d, ds, hd, hdig⟩ := dec_cons n
  have := readDigits_dec_of n rest h
  rw [hd] at this ⊢
  simp only [List.cons_append, readNat, hdig, ite_true] at this ⊢
  rw [this]

/-! ## Literal text -/

def expect : List Char → List Char → Option (List Char)
  | [], cs => some cs
  | p :: ps, c :: cs => if p = c then expect ps cs else none
  | _ :: _, [] => none

theorem expect_append : ∀ (p rest : List Char), expect p (p ++ rest) = some rest
  | [], _ => rfl
  | p :: ps, rest => by simp [expect, expect_append ps rest]

/-! ## Forms -/

def wiresChars (ws : List Nat) : List Char := ws.flatMap fun w => ' ' :: dec w

def readWires : List Char → List Nat × List Char
  | ' ' :: d :: rest =>
    if d.isDigit then
      let r := readDigits 0 (d :: rest)
      let s := readWires r.2
      (r.1 :: s.1, s.2)
    else ([], ' ' :: d :: rest)
  | cs => ([], cs)
termination_by cs => cs.length
decreasing_by have := readDigits_length 0 (d :: rest); simp only [List.length_cons] at *; omega

theorem readWires_length (cs : List Char) : (readWires cs).2.length ≤ cs.length := by
  induction cs using readWires.induct with
  | case1 d rest hd r ih =>
    have ih' : (readWires (readDigits 0 (d :: rest)).2).2.length ≤ (readDigits 0 (d :: rest)).2.length := ih
    rw [readWires]; simp only [hd, ite_true]
    have := readDigits_length 0 (d :: rest)
    simp only [List.length_cons] at *; omega
  | case2 d rest hd => rw [readWires]; simp [hd]
  | case3 cs h => rw [readWires.eq_2 cs h]; exact Nat.le_refl _

theorem readWires_follow (rest : List Char) (h : Follow rest) : readWires rest = ([], rest) := by
  rcases h with rfl | ⟨t, rfl⟩ | ⟨t, rfl⟩
  · rw [readWires.eq_2] <;> (intro d r h; cases h)
  · rw [readWires.eq_2] <;> (intro d r h; cases h)
  · rw [readWires]; simp only [show ('|').isDigit = false by decide]; rfl

theorem follow_stop (rest : List Char) (h : Follow rest) : readDigits 0 rest = (0, rest) := readDigits_follow 0 rest h

theorem readWires_chars (ws : List Nat) (rest : List Char) (h : Follow rest) :
    readWires (wiresChars ws ++ rest) = (ws, rest) := by
  induction ws with
  | nil => exact readWires_follow rest h
  | cons w ws ih =>
    obtain ⟨d, ds, hd, hdig⟩ := dec_cons w
    have hnext : readDigits w (wiresChars ws ++ rest) = (w, wiresChars ws ++ rest) := by
      cases ws with
      | nil => exact readDigits_follow w rest h
      | cons v vs => simp [wiresChars, readDigits] <;> decide
    have hr := readDigits_dec_of w _ hnext
    rw [hd] at hr
    have e : wiresChars (w :: ws) ++ rest = ' ' :: d :: (ds ++ (wiresChars ws ++ rest)) := by
      simp [wiresChars, hd]
    rw [e, readWires]
    simp only [hdig, ite_true, List.cons_append] at hr ⊢
    rw [hr]
    simp only
    rw [ih]

def linChars (l : Lin) : List Char := (if l.c then '1' else '0') :: wiresChars l.ws

def readLin : List Char → Option (Lin × List Char)
  | '0' :: cs => some (⟨false, (readWires cs).1⟩, (readWires cs).2)
  | '1' :: cs => some (⟨true, (readWires cs).1⟩, (readWires cs).2)
  | _ => none

theorem readLin_chars (l : Lin) (rest : List Char) (h : Follow rest) : readLin (linChars l ++ rest) = some (l, rest) := by
  obtain ⟨c, ws⟩ := l
  cases c <;> simp [linChars, readLin, readWires_chars ws rest h]

theorem readLin_length {cs : List Char} {l : Lin} {r : List Char} (h : readLin cs = some (l, r)) : r.length < cs.length := by
  unfold readLin at h
  split at h <;> simp only [Option.some.injEq, Prod.mk.injEq, reduceCtorEq] at h
  all_goals (obtain ⟨_, rfl⟩ := h; have := readWires_length ‹List Char›; simp only [List.length_cons]; omega)

/-! ## Lines -/

def lines {α : Type} (g : α → List Char) (xs : List α) : List Char := xs.flatMap fun x => g x ++ ['\n']

def readLines {α : Type} (f : List Char → Option (α × List Char)) : Nat → List Char → Option (List α × List Char)
  | 0, cs => some ([], cs)
  | k + 1, cs => do
    let (x, cs) ← f cs
    let cs ← expect ['\n'] cs
    let (xs, cs) ← readLines f k cs
    pure (x :: xs, cs)

theorem readLines_chars {α : Type} (f : List Char → Option (α × List Char)) (g : α → List Char)
    (hf : ∀ x rest, Follow rest → f (g x ++ rest) = some (x, rest)) :
    ∀ (xs : List α) (rest : List Char), readLines f xs.length (lines g xs ++ rest) = some (xs, rest)
  | [], rest => rfl
  | x :: xs, rest => by
    simp only [lines, List.flatMap_cons, List.append_assoc, List.length_cons, readLines, List.cons_append]
    rw [hf x _ (Or.inr (Or.inl ⟨_, rfl⟩))]
    simp only [Option.bind_eq_bind, Option.bind_some, List.nil_append]
    rw [show expect ['\n'] ('\n' :: (List.flatMap (fun x => g x ++ ['\n']) xs ++ rest)) =
      some (List.flatMap (fun x => g x ++ ['\n']) xs ++ rest) from expect_append ['\n'] _]
    simp only [Option.bind_some]
    have := readLines_chars f g hf xs rest
    simp only [lines] at this
    rw [this]; rfl

/-! ## Circuits -/

def sep : List Char := [' ', '|', ' ']

def rowChars (r : Row) : List Char :=
  dec r.out ++ (sep ++ (linChars r.a ++ (sep ++ (linChars r.b ++ (sep ++ linChars r.c)))))

def readRow (cs : List Char) : Option (Row × List Char) := do
  let (o, cs) ← readNat cs
  let cs ← expect sep cs
  let (a, cs) ← readLin cs
  let cs ← expect sep cs
  let (b, cs) ← readLin cs
  let cs ← expect sep cs
  let (c, cs) ← readLin cs
  pure (⟨o, a, b, c⟩, cs)

theorem follow_sep (t : List Char) : Follow (sep ++ t) := Or.inr (Or.inr ⟨' ' :: t, rfl⟩)

theorem readRow_chars (r : Row) (rest : List Char) (h : Follow rest) : readRow (rowChars r ++ rest) = some (r, rest) := by
  obtain ⟨o, a, b, c⟩ := r
  simp only [readRow, rowChars, List.append_assoc]
  rw [readNat_dec o _ (readDigits_follow o _ (follow_sep _))]
  simp only [Option.bind_eq_bind, Option.bind_some, expect_append]
  rw [readLin_chars a _ (follow_sep _)]
  simp only [Option.bind_some, expect_append]
  rw [readLin_chars b _ (follow_sep _)]
  simp only [Option.bind_some, expect_append]
  rw [readLin_chars c _ h]
  rfl

def kwXorand : List Char := ['x', 'o', 'r', 'a', 'n', 'd', ' ', 'i', 'n', 'p', 'u', 't', 's', ' ']
def kwRows : List Char := [' ', 'r', 'o', 'w', 's', ' ']
def kwOutputs : List Char := [' ', 'o', 'u', 't', 'p', 'u', 't', 's', ' ']

def circuitChars (C : Circuit) : List Char :=
  kwXorand ++ (dec C.inputs ++ (kwRows ++ (dec C.rows.length ++ (kwOutputs ++ (dec C.outputs.length ++
    ('\n' :: (lines rowChars C.rows ++ lines linChars C.outputs)))))))

def parseCircuitChars (cs : List Char) : Option Circuit := do
  let cs ← expect kwXorand cs
  let (i, cs) ← readNat cs
  let cs ← expect kwRows cs
  let (r, cs) ← readNat cs
  let cs ← expect kwOutputs cs
  let (o, cs) ← readNat cs
  let cs ← expect ['\n'] cs
  let (rows, cs) ← readLines readRow r cs
  let (outs, cs) ← readLines readLin o cs
  if cs = [] then pure ⟨i, rows, outs⟩ else none

theorem readDigits_space (v : Nat) (t : List Char) : readDigits v (' ' :: t) = (v, ' ' :: t) := by
  simp [readDigits] <;> decide

theorem readDigits_nl (v : Nat) (t : List Char) : readDigits v ('\n' :: t) = (v, '\n' :: t) := by
  simp [readDigits] <;> decide

theorem readDigits_kw (v : Nat) (kw t : List Char) (h : ∃ k, kw = ' ' :: k) : readDigits v (kw ++ t) = (v, kw ++ t) := by
  obtain ⟨k, rfl⟩ := h; exact readDigits_space v _

theorem parseCircuitChars_chars (C : Circuit) : parseCircuitChars (circuitChars C) = some C := by
  obtain ⟨i, rows, outs⟩ := C
  simp only [parseCircuitChars, circuitChars, expect_append, Option.bind_eq_bind, Option.bind_some]
  rw [readNat_dec i _ (readDigits_kw i kwRows _ ⟨_, rfl⟩)]
  simp only [Option.bind_some, expect_append]
  rw [readNat_dec _ _ (readDigits_kw _ kwOutputs _ ⟨_, rfl⟩)]
  simp only [Option.bind_some, expect_append]
  rw [readNat_dec _ _ (readDigits_nl _ _)]
  simp only [Option.bind_some]
  rw [show expect ['\n'] ('\n' :: (lines rowChars rows ++ lines linChars outs)) =
    some (lines rowChars rows ++ lines linChars outs) from expect_append ['\n'] _]
  simp only [Option.bind_some]
  rw [readLines_chars readRow rowChars readRow_chars rows]
  simp only [Option.bind_some]
  have := readLines_chars readLin linChars readLin_chars outs []
  rw [List.append_nil] at this
  rw [this]; rfl

/-- The emitted text of a circuit. -/
def renderCircuit (C : Circuit) : String := String.ofList (circuitChars C)

def parseCircuit (s : String) : Option Circuit := parseCircuitChars s.toList

/-- **The text determines the circuit.** -/
theorem parse_renderCircuit (C : Circuit) : parseCircuit (renderCircuit C) = some C := by
  rw [parseCircuit, renderCircuit, String.toList_ofList, parseCircuitChars_chars]

/-! ## Programs -/

/-- What a program's text records: its input count, each call's callee name and input forms,
and its output forms. The callee is the artifact of that name; each call's outputs are the next
wires (`Prog.Wf`). -/
def skeleton (P : Prog) : Nat × List (String × List Lin) × List Lin :=
  (P.inputs, P.calls.map (fun c => (c.name, c.ins)), P.outputs)

def callChars (c : String × List Lin) : List Char := c.1.toList ++ c.2.flatMap fun l => sep ++ linChars l

/-- A name: every character up to a space or a newline. -/
def readName : List Char → List Char × List Char
  | [] => ([], [])
  | c :: cs => if c = ' ' ∨ c = '\n' then ([], c :: cs) else
    let r := readName cs
    (c :: r.1, r.2)

def readIns : List Char → List Lin × List Char
  | ' ' :: '|' :: ' ' :: cs =>
    match h : readLin cs with
    | some (l, r) =>
      have : r.length < cs.length := readLin_length h
      let s := readIns r
      (l :: s.1, s.2)
    | none => ([], ' ' :: '|' :: ' ' :: cs)
  | cs => ([], cs)
termination_by cs => cs.length

def readCall (cs : List Char) : Option ((String × List Lin) × List Char) :=
  let n := readName cs
  let i := readIns n.2
  some ((String.ofList n.1, i.1), i.2)

def NameOk (s : String) : Prop := ∀ c ∈ s.toList, c ≠ ' ' ∧ c ≠ '\n'

theorem readName_chars (n : List Char) (hn : ∀ c ∈ n, c ≠ ' ' ∧ c ≠ '\n') (rest : List Char)
    (hr : rest = [] ∨ (∃ t, rest = ' ' :: t) ∨ (∃ t, rest = '\n' :: t)) : readName (n ++ rest) = (n, rest) := by
  induction n with
  | nil => rcases hr with rfl | ⟨t, rfl⟩ | ⟨t, rfl⟩ <;> simp [readName]
  | cons c n ih =>
    have hc := hn c (List.mem_cons_self ..)
    simp only [List.cons_append, readName, hc.1, hc.2, or_self, ite_false]
    rw [ih fun d hd => hn d (List.mem_cons_of_mem _ hd)]

theorem readIns_follow (rest : List Char) (h : rest = [] ∨ ∃ t, rest = '\n' :: t) : readIns rest = ([], rest) := by
  rcases h with rfl | ⟨t, rfl⟩
  · exact readIns.eq_2 _ (by intro cs h; cases h)
  · exact readIns.eq_2 _ (by intro cs h; cases h)

theorem readIns_chars (ins : List Lin) (rest : List Char) (h : rest = [] ∨ ∃ t, rest = '\n' :: t) :
    readIns (ins.flatMap (fun l => sep ++ linChars l) ++ rest) = (ins, rest) := by
  induction ins with
  | nil => exact readIns_follow rest h
  | cons l ins ih =>
    have hf : Follow (ins.flatMap (fun l => sep ++ linChars l) ++ rest) := by
      cases ins with
      | nil => rcases h with rfl | ⟨t, rfl⟩
               · exact Or.inl rfl
               · exact Or.inr (Or.inl ⟨t, rfl⟩)
      | cons m ms => exact Or.inr (Or.inr ⟨_, rfl⟩)
    have hl := readLin_chars l _ hf
    simp only [List.flatMap_cons, List.append_assoc, sep, List.cons_append, List.nil_append] at hl ih ⊢
    rw [readIns]
    split
    · rename_i l' r' hlr
      rw [hl] at hlr
      simp only [Option.some.injEq, Prod.mk.injEq] at hlr
      obtain ⟨rfl, rfl⟩ := hlr
      rw [ih]
    · rename_i hnone; rw [hl] at hnone; cases hnone

theorem readCall_chars (c : String × List Lin) (hc : NameOk c.1) (rest : List Char)
    (h : rest = [] ∨ ∃ t, rest = '\n' :: t) : readCall (callChars c ++ rest) = some (c, rest) := by
  obtain ⟨name, ins⟩ := c
  have hnr : (ins.flatMap fun l => sep ++ linChars l) ++ rest = [] ∨
      (∃ t, (ins.flatMap fun l => sep ++ linChars l) ++ rest = ' ' :: t) ∨
      (∃ t, (ins.flatMap fun l => sep ++ linChars l) ++ rest = '\n' :: t) := by
    cases ins with
    | nil => rcases h with rfl | ⟨t, rfl⟩
             · exact Or.inl rfl
             · exact Or.inr (Or.inr ⟨t, rfl⟩)
    | cons m ms => exact Or.inr (Or.inl ⟨_, rfl⟩)
  simp only [readCall, callChars, List.append_assoc]
  rw [readName_chars name.toList hc _ hnr]
  simp only [readIns_chars ins rest h, String.ofList_toList]

def kwProg : List Char := ['p', 'r', 'o', 'g', ' ', 'i', 'n', 'p', 'u', 't', 's', ' ']
def kwCalls : List Char := [' ', 'c', 'a', 'l', 'l', 's', ' ']

def skeletonChars (S : Nat × List (String × List Lin) × List Lin) : List Char :=
  kwProg ++ (dec S.1 ++ (kwCalls ++ (dec S.2.1.length ++ (kwOutputs ++ (dec S.2.2.length ++
    ('\n' :: (lines callChars S.2.1 ++ lines linChars S.2.2)))))))

def parseSkeletonChars (cs : List Char) : Option (Nat × List (String × List Lin) × List Lin) := do
  let cs ← expect kwProg cs
  let (i, cs) ← readNat cs
  let cs ← expect kwCalls cs
  let (k, cs) ← readNat cs
  let cs ← expect kwOutputs cs
  let (o, cs) ← readNat cs
  let cs ← expect ['\n'] cs
  let (calls, cs) ← readLines readCall k cs
  let (outs, cs) ← readLines readLin o cs
  if cs = [] then pure (i, calls, outs) else none

theorem readLines_calls (xs : List (String × List Lin)) (hx : ∀ c ∈ xs, NameOk c.1) (rest : List Char) :
    readLines readCall xs.length (lines callChars xs ++ rest) = some (xs, rest) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    simp only [lines, List.flatMap_cons, List.append_assoc, List.length_cons, readLines, List.cons_append]
    rw [readCall_chars x (hx x (List.mem_cons_self ..)) _ (Or.inr ⟨_, rfl⟩)]
    simp only [Option.bind_eq_bind, Option.bind_some, List.nil_append]
    rw [show expect ['\n'] ('\n' :: (List.flatMap (fun x => callChars x ++ ['\n']) xs ++ rest)) =
      some (List.flatMap (fun x => callChars x ++ ['\n']) xs ++ rest) from expect_append ['\n'] _]
    simp only [Option.bind_some]
    have := ih fun c hc => hx c (List.mem_cons_of_mem _ hc)
    simp only [lines] at this
    rw [this]; rfl

/-- The emitted text of a program. -/
def renderProg (P : Prog) : String := String.ofList (skeletonChars (skeleton P))

def parseProg (s : String) : Option (Nat × List (String × List Lin) × List Lin) := parseSkeletonChars s.toList

/-- **The text determines the program's calls.** For call names without a space or newline,
parsing the printed program gives back its input count, each call's callee name and input forms,
and its output forms. -/
theorem parse_renderProg (P : Prog) (hn : ∀ c ∈ P.calls, NameOk c.name) : parseProg (renderProg P) = some (skeleton P) := by
  obtain ⟨i, calls, outs⟩ := P
  simp only [parseProg, renderProg, String.toList_ofList, parseSkeletonChars, skeletonChars, skeleton,
    expect_append, Option.bind_eq_bind, Option.bind_some]
  rw [readNat_dec i _ (readDigits_kw i kwCalls _ ⟨_, rfl⟩)]
  simp only [Option.bind_some, expect_append]
  rw [readNat_dec _ _ (readDigits_kw _ kwOutputs _ ⟨_, rfl⟩)]
  simp only [Option.bind_some, expect_append]
  rw [readNat_dec _ _ (readDigits_nl _ _)]
  simp only [Option.bind_some]
  rw [show expect ['\n'] ('\n' :: (lines callChars (calls.map fun c => (c.name, c.ins)) ++ lines linChars outs)) =
    some (lines callChars (calls.map fun c => (c.name, c.ins)) ++ lines linChars outs) from expect_append ['\n'] _]
  simp only [Option.bind_some]
  have hl := readLines_calls (calls.map fun c => (c.name, c.ins)) (by
    intro c hc; simp only [List.mem_map] at hc; obtain ⟨c', hc', rfl⟩ := hc; exact hn c' hc') (lines linChars outs)
  rw [hl]
  simp only [Option.bind_some]
  have := readLines_chars readLin linChars readLin_chars outs []
  rw [List.append_nil] at this
  rw [this]; rfl

end PqTlsn.Circuit.Text
