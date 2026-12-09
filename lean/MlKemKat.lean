import PqTlsn.Spec.MlKem

/-! `pqtlsn-mlkem-kat <path to mlkem.kat.txt> [limit]`: run `PqTlsn.Spec.MlKem` with SHA-3 against
the NIST ACVP lines of `crates/pqtlsn-crypto/tests/kat/mlkem.kat.txt` (keygen: SHA3-256 of `ek`
and `dk`; encap: SHA3-256 of `c` and `K`; decap: `K`, valid and implicitly rejected), print one
line per case and exit non-zero on any mismatch. -/

open PqTlsn.Spec.MlKem

def hexVal (c : Char) : Nat :=
  if c.isDigit then c.toNat - '0'.toNat else c.toLower.toNat - 'a'.toNat + 10

def unhex (s : String) : List UInt8 :=
  let cs := s.toList
  (List.range (cs.length / 2)).map fun i =>
    UInt8.ofNat (16 * hexVal (cs.getD (2 * i) '0') + hexVal (cs.getD (2 * i + 1) '0'))

def paramsOf (s : String) : Option Params :=
  if s = "768" then some mlkem768 else if s = "1024" then some mlkem1024 else none

def check (w : List String) : Option (String × Bool) :=
  match w with
  | ["keygen", set, tc, d, z, hek, hdk] => do
    let p ← paramsOf set
    let (ek, dk) := keyGenInternal p sha3 (unhex d) (unhex z)
    some (s!"keygen {set} {tc}", PqTlsn.Spec.Sha3.sha3_256 ek == unhex hek && PqTlsn.Spec.Sha3.sha3_256 dk == unhex hdk)
  | ["encap", set, tc, ek, m, hc, k] => do
    let p ← paramsOf set
    let (K, c) := encapsInternal p sha3 (unhex ek) (unhex m)
    some (s!"encap {set} {tc}", PqTlsn.Spec.Sha3.sha3_256 c == unhex hc && K == unhex k)
  | ["decap", set, tc, valid, dk, c, k] => do
    let p ← paramsOf set
    some (s!"decap {set} {tc} valid={valid}", decapsInternal p sha3 (unhex dk) (unhex c) == unhex k)
  | _ => none

def main (args : List String) : IO UInt32 := do
  let path := args.headD "../crates/pqtlsn-crypto/tests/kat/mlkem.kat.txt"
  let limit := (args.getD 1 "1000000").toNat!
  let lines := (← IO.FS.lines path).toList.filter fun l => !l.startsWith "#" && l.length > 2
  let mut bad := 0
  let mut done := 0
  let mut perKind : List (String × Nat) := []
  for l in lines do
    let w := (l.splitOn " ").filter (· != "")
    let kind := w.headD ""
    let seen := (perKind.lookup kind).getD 0
    if seen ≥ limit then continue
    match check w with
    | some (name, ok) =>
      IO.println s!"{if ok then "ok  " else "FAIL"} {name}"
      done := done + 1
      perKind := (kind, seen + 1) :: perKind.filter (·.1 != kind)
      if !ok then bad := bad + 1
    | none => pure ()
  IO.println s!"{done} cases, {bad} failures"
  return if bad == 0 && done > 0 then 0 else 1
