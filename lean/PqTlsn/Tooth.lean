import Lean

namespace PqTlsn

/-- A machine-checked adversarial counterexample and its executable trace.

`securityClaim` is the claim that becomes false when a security precondition is
removed. `counterexample` refutes that claim; `trace` evaluates the concrete
attack. -/
structure Tooth where
  securityClaim : Prop
  counterexample : securityClaim → False
  trace : Bool
  trace_holds : trace = true

end PqTlsn

/-- Check both the kernel proof and the executable trace of a counterexample. -/
syntax "#tooth " term : command

open Lean Elab Command in
elab "#tooth " t:term : command => do
  elabCommand (← `(#check ($t).counterexample))
  elabCommand (← `(#guard ($t).trace))
