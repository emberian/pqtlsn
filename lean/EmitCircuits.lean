import PqTlsn.Circuit.Sha256
import PqTlsn.Circuit.Sha512
import PqTlsn.Circuit.Keccak
import PqTlsn.Circuit.Decode
import PqTlsn.Circuit.ChaCha20
import PqTlsn.Circuit.Kdf
import PqTlsn.Circuit.Handshake

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog

/-! `pqtlsn-circuit-emit emit DIR` | `pqtlsn-circuit-emit check DIR`

Writes (or compares byte for byte) every circuit `pqtlsn-mpc` loads, as `DIR/<name>.xorand`:

    xorand inputs I rows R outputs O
    OUT | C W... | C W... | C W...        (R lines: the row  w(OUT) = A(w) B(w) + C(w))
    C W...                                (O lines: the output forms)

Each form is its constant bit `C` (`0` or `1`) followed by its wires; inputs are wires
`0 .. I - 1`. What each file means is the theorem named beside it below. A circuit that is not
well-formed (`Circuit.Wf`) is refused rather than written. -/

/-- The artifacts: file stem, circuit, and the theorem that states what it computes. -/
def artifacts : List (String × Circuit × String) :=
  [("sha256_compress", PqTlsn.Circuit.Sha256.shaCircuit, "PqTlsn.Circuit.Sha256.sha256_circuit_eval"),
   ("sha512_compress", PqTlsn.Circuit.Sha512.shaCircuit, "PqTlsn.Circuit.Sha512.sha512_circuit_eval"),
   ("keccak_f1600", PqTlsn.Circuit.Keccak.keccakCircuit, "PqTlsn.Circuit.Keccak.keccak_circuit_eval"),
   ("chacha20_block", PqTlsn.Circuit.ChaCha20.chachaCircuit, "PqTlsn.Circuit.ChaCha20.chacha_circuit_eval"),
   ("decode_rounded_n2_k6", PqTlsn.Circuit.Decode.decodeCircuit 4 1, "PqTlsn.Circuit.Decode.decode_n2_k6"),
   ("decode_rounded_n2_k7", PqTlsn.Circuit.Decode.decodeCircuit 5 1, "PqTlsn.Circuit.Decode.decode_n2_k7"),
   ("decode_rounded_n3_k6", PqTlsn.Circuit.Decode.decodeCircuit 4 2, "PqTlsn.Circuit.Decode.decode_n3_k6"),
   ("decode_rounded_n4_k7", PqTlsn.Circuit.Decode.decodeCircuit 5 3, "PqTlsn.Circuit.Decode.decode_n4_k7"),
   ("decode_rounded_n5_k7", PqTlsn.Circuit.Decode.decodeCircuit 5 4, "PqTlsn.Circuit.Decode.decode_n5_k7")]

/-- Programs of calls to the circuits above (`DIR/<name>.prog`, `PqTlsn.Circuit.Prog.renderProg`). -/
def programs : List (String × Prog × String) :=
  [("app_keys_sha256", PqTlsn.Circuit.Kdf.appKeysProg, "PqTlsn.Circuit.Kdf.appKeys_eval")] ++
  ([(4, 1), (5, 1), (4, 2), (5, 3), (5, 4)].map fun (k, n) =>
    (s!"handshake_mlkem_sha256_n{n + 1}_k{k + 2}", PqTlsn.Circuit.Handshake.hsProg k n,
      "PqTlsn.Circuit.Handshake.handshake_eval"))

def main (args : List String) : IO UInt32 := do
  match args with
  | ["emit", dir] =>
    IO.FS.createDirAll dir
    for (name, C, thm) in artifacts do
      unless C.Wf do
        IO.eprintln s!"{name}: not well-formed"; return 1
      IO.FS.writeFile s!"{dir}/{name}.xorand" (renderCircuit C)
      IO.println s!"{dir}/{name}.xorand  ({C.rows.length} rows; {thm})"
    for (name, P, thm) in programs do
      unless P.Wf do
        IO.eprintln s!"{name}: not well-formed"; return 1
      IO.FS.writeFile s!"{dir}/{name}.prog" (renderProg P)
      IO.println s!"{dir}/{name}.prog  ({P.calls.length} calls; {thm})"
    return 0
  | ["check", dir] =>
    let mut ok := true
    for (name, C, _) in artifacts do
      let path := s!"{dir}/{name}.xorand"
      let same ← try pure ((← IO.FS.readFile path) == renderCircuit C) catch _ => pure false
      if same && C.Wf then IO.println s!"{path}: matches" else
        IO.eprintln s!"{path}: does not match the Lean circuit"; ok := false
    for (name, P, _) in programs do
      let path := s!"{dir}/{name}.prog"
      let same ← try pure ((← IO.FS.readFile path) == renderProg P) catch _ => pure false
      if same && P.Wf then IO.println s!"{path}: matches" else
        IO.eprintln s!"{path}: does not match the Lean program"; ok := false
    return if ok then 0 else 1
  | _ => IO.eprintln "usage: pqtlsn-circuit-emit (emit | check) DIR"; return 2
