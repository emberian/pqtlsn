import PqTlsn.Circuit.Sha256
import PqTlsn.Circuit.Sha512
import PqTlsn.Circuit.Keccak
import PqTlsn.Circuit.Decode
import PqTlsn.Circuit.ChaCha20
import PqTlsn.Circuit.Kdf
import PqTlsn.Circuit.Handshake
import PqTlsn.Circuit.Arith
import PqTlsn.Circuit.MulMod
import PqTlsn.Circuit.RespCheck
import PqTlsn.Circuit.RequestTag
import PqTlsn.Circuit.KeyUpdate
import PqTlsn.Circuit.Text
import PqTlsn.Circuit.AppStage
import PqTlsn.Circuit.Release
import PqTlsn.Circuit.KeySchedule
import PqTlsn.Circuit.KeyScheduleGated
import PqTlsn.Circuit.HandshakeSplit
import PqTlsn.Circuit.Resumption
import PqTlsn.Circuit.Hybrid
import PqTlsn.Circuit.Stages384
import PqTlsn.Circuit.HybridH1
import PqTlsn.Circuit.Aes
import PqTlsn.Circuit.Gf128
import PqTlsn.Circuit.Fact

open PqTlsn.Circuit.XorAnd PqTlsn.Circuit.Prog PqTlsn.Circuit.Text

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
   ("decode_rounded_n5_k7", PqTlsn.Circuit.Decode.decodeCircuit 5 4, "PqTlsn.Circuit.Decode.decode_n5_k7"),
   ("add_mod_p1305", PqTlsn.Circuit.Arith.addModCircuit 128 PqTlsn.Circuit.Arith.p1305,
     "PqTlsn.Circuit.Arith.addMod_circuit_eval"),
   ("sub_mod_p1305", PqTlsn.Circuit.Arith.subModCircuit 128 PqTlsn.Circuit.Arith.p1305,
     "PqTlsn.Circuit.Arith.subMod_circuit_eval"),
   ("add_mod_p25519", PqTlsn.Circuit.Arith.addModCircuit 253 PqTlsn.Circuit.Arith.p25519,
     "PqTlsn.Circuit.Arith.addMod_circuit_eval"),
   ("sub_mod_p25519", PqTlsn.Circuit.Arith.subModCircuit 253 PqTlsn.Circuit.Arith.p25519,
     "PqTlsn.Circuit.Arith.subMod_circuit_eval"),
   ("add_mod_q", PqTlsn.Circuit.Arith.addModCircuit 10 PqTlsn.Circuit.Arith.q, "PqTlsn.Circuit.Arith.addMod_circuit_eval"),
   ("add_2e128", PqTlsn.Circuit.Arith.addCircuit 126, "PqTlsn.Circuit.Arith.add_circuit_eval"),
   ("mul_mod_p1305", PqTlsn.Circuit.MulMod.mulModCircuit, "PqTlsn.Circuit.MulMod.mulMod_circuit_eval"),
   ("resp_record", PqTlsn.Circuit.RespCheck.recordCircuit, "PqTlsn.Circuit.RespCheck.respRecord_eval"),
   ("resp_fold", PqTlsn.Circuit.RespCheck.foldCircuit, "PqTlsn.Circuit.RespCheck.respFold_eval"),
   ("resp_mac", PqTlsn.Circuit.RespCheck.macCircuit, "PqTlsn.Circuit.RespCheck.respMac_eval"),
   ("resp_gate", PqTlsn.Circuit.RespCheck.gateCircuit, "PqTlsn.Circuit.RespCheck.respGate_eval"),
   ("eq_p1305", PqTlsn.Circuit.RequestTag.eqCircuit, "PqTlsn.Circuit.RequestTag.eq_circuit_eval"),
   ("and2", PqTlsn.Circuit.RequestTag.and2Circuit, "PqTlsn.Circuit.RequestTag.and2_circuit_eval"),
   ("gate_128", PqTlsn.Circuit.RequestTag.gateCircuit, "PqTlsn.Circuit.RequestTag.gate_circuit_eval"),
   ("printable_ascii", PqTlsn.Circuit.Arith.printableCircuit, "PqTlsn.Circuit.Arith.printable_circuit_eval"),
   ("cbd2_count", PqTlsn.Circuit.Arith.cbdCountCircuit, "PqTlsn.Circuit.Arith.cbdCount_circuit_eval"),
   ("aes128_expand", PqTlsn.Circuit.Aes.expandCircuit 4 10, "PqTlsn.Circuit.Aes.expand_circuit_eval"),
   ("aes256_expand", PqTlsn.Circuit.Aes.expandCircuit 8 14, "PqTlsn.Circuit.Aes.expand_circuit_eval"),
   ("aes128_cipher", PqTlsn.Circuit.Aes.cipherCircuit 10, "PqTlsn.Circuit.Aes.cipher_circuit_eval"),
   ("aes256_cipher", PqTlsn.Circuit.Aes.cipherCircuit 14, "PqTlsn.Circuit.Aes.cipher_circuit_eval"),
   ("gf128_mul", PqTlsn.Circuit.Gf128.mulCircuit, "PqTlsn.Circuit.Gf128.gf128_circuit_eval"),
   ("digit_class", PqTlsn.Circuit.Fact.digitCircuit, "PqTlsn.Circuit.Fact.digit_circuit_eval"),
   ("json_str_class", PqTlsn.Circuit.Fact.strClassCircuit, "PqTlsn.Circuit.Fact.strClass_circuit_eval"),
   ("dec_step", PqTlsn.Circuit.Fact.stepCircuit, "PqTlsn.Circuit.Fact.step_circuit_eval")] ++
  -- The gates of the key-schedule stages gated on agreement, for one to four seats (one name
  -- per distinct size: Ms with three seats and H2 with one share a gate).
  ((([1, 2, 3, 4].flatMap fun c => [(c * 768, 1024), (c * 256, 1024), (c * 512, 1280), (c * 512, 352)]).eraseDups).map
    fun (l, m) => (PqTlsn.Circuit.KeyScheduleGated.gateName l m, PqTlsn.Circuit.KeyScheduleGated.gateCircuit l m,
      "PqTlsn.Circuit.KeyScheduleGated.gate_circuit_eval"))

/-- Programs of calls to the circuits above (`DIR/<name>.prog`, `PqTlsn.Circuit.Text.renderProg`). -/
def programs : List (String × Prog × String) :=
  [("app_stage_sha256", PqTlsn.Circuit.AppStage.appStageProg 32, "PqTlsn.Circuit.AppStage.appStage_eval"),
   ("app_stage_sha256_k16", PqTlsn.Circuit.AppStage.appStageProg 16, "PqTlsn.Circuit.AppStage.appStage_eval"),
   ("sats_commit_keccak256", PqTlsn.Circuit.AppStage.satsCommitProg, "PqTlsn.Circuit.AppStage.satsCommit_eval"),
   ("release_shares_h32", PqTlsn.Circuit.Release.releaseProg 32, "PqTlsn.Circuit.Release.release_eval"),
   ("release_shares_h48", PqTlsn.Circuit.Release.releaseProg 48, "PqTlsn.Circuit.Release.release_eval"),
   ("release_masked_h32", PqTlsn.Circuit.Release.maskProg 32, "PqTlsn.Circuit.Release.mask_eval"),
   ("release_masked_h48", PqTlsn.Circuit.Release.maskProg 48, "PqTlsn.Circuit.Release.mask_eval"),
   ("pad_commit_h32", PqTlsn.Circuit.Release.padCommitProg 32, "PqTlsn.Circuit.Release.padCommit_eval"),
   ("pad_commit_h48", PqTlsn.Circuit.Release.padCommitProg 48, "PqTlsn.Circuit.Release.padCommit_eval"),
   ("key_update_sha256", PqTlsn.Circuit.KeyUpdate.keyUpdateProg, "PqTlsn.Circuit.KeyUpdate.keyUpdate_eval"),
   ("handshake_split_sha256", PqTlsn.Circuit.HandshakeSplit.splitProg, "PqTlsn.Circuit.HandshakeSplit.handshake_split_eval"),
   ("tth_outer_sha256", PqTlsn.Circuit.Resumption.outerProg, "PqTlsn.Circuit.Resumption.outer_eval"),
   ("tth_inner_hs_sha256", PqTlsn.Circuit.Resumption.innerHsProg, "PqTlsn.Circuit.Resumption.inner_eval"),
   ("tth_inner_ap_sha256", PqTlsn.Circuit.Resumption.innerApProg, "PqTlsn.Circuit.Resumption.inner_eval"),
   ("traffic_keys_sha256", PqTlsn.Circuit.Resumption.trafficKeysProg, "PqTlsn.Circuit.Resumption.trafficKeys_eval"),
   ("ks_h2_sha256", PqTlsn.Circuit.KeySchedule.h2Prog, "PqTlsn.Circuit.KeySchedule.h2_eval"),
   ("ks_ms_sha256", PqTlsn.Circuit.KeySchedule.msProg, "PqTlsn.Circuit.KeySchedule.ms_eval"),
   ("ks_a1_sha256", PqTlsn.Circuit.KeySchedule.a1Prog, "PqTlsn.Circuit.KeySchedule.a1_eval"),
   ("ks_a2_sha256", PqTlsn.Circuit.KeySchedule.a2Prog, "PqTlsn.Circuit.KeySchedule.a2_eval"),
   ("dec_cmp20", PqTlsn.Circuit.Fact.decCmpProg 20, "PqTlsn.Circuit.Fact.decCmp_eval, decCmp_numeric"),
   ("field_keccak256", PqTlsn.Circuit.Fact.fieldKeccakProg, "PqTlsn.Circuit.Fact.fieldKeccak_eval")] ++
  -- The request record's tag, released only on a checked Poly1305 ladder, for two to five parties.
  ([2, 3, 4, 5].map fun n => (s!"req_tag_n{n}", PqTlsn.Circuit.RequestTag.reqProg n,
    "PqTlsn.Circuit.RequestTag.reqTag_eval")) ++
  ([1, 2, 3, 4].flatMap fun c =>
    [(s!"ks_h2_gated_sha256_n{c + 1}", PqTlsn.Circuit.KeyScheduleGated.h2G c,
       "PqTlsn.Circuit.KeyScheduleGated.h2G_refuses, h2G_eval, schedule_rfc8446"),
     (s!"ks_ms_gated_sha256_n{c + 1}", PqTlsn.Circuit.KeyScheduleGated.msG c,
       "PqTlsn.Circuit.KeyScheduleGated.msG_refuses, msG_eval, schedule_rfc8446"),
     (s!"ks_a1_gated_sha256_n{c + 1}", PqTlsn.Circuit.KeyScheduleGated.a1G c,
       "PqTlsn.Circuit.KeyScheduleGated.a1G_refuses, a1G_eval, schedule_rfc8446"),
     (s!"ks_a2_gated_sha256_n{c + 1}", PqTlsn.Circuit.KeyScheduleGated.a2G c,
       "PqTlsn.Circuit.KeyScheduleGated.a2G_refuses, a2G_eval, schedule_rfc8446")]) ++
  ([(4, 1), (5, 1), (4, 2), (5, 3), (5, 4)].map fun (k, n) =>
    (s!"ks_h1_mlkem_sha256_n{n + 1}_k{k + 2}", PqTlsn.Circuit.KeySchedule.h1Prog k n,
      "PqTlsn.Circuit.KeySchedule.h1_eval")) ++
  ([(4, 1), (4, 2), (5, 3), (5, 4)].map fun (k, n) =>
    (s!"handshake_x25519mlkem_sha256_n{n + 1}_k{k + 2}", PqTlsn.Circuit.Hybrid.hybridProg k n,
      "PqTlsn.Circuit.Hybrid.hybrid_eval")) ++
  ([(4, 1), (4, 2), (5, 3), (5, 4)].map fun (k, n) =>
    (s!"ks_h1_x25519mlkem_sha256_n{n + 1}_k{k + 2}", PqTlsn.Circuit.HybridH1.hybridH1Prog k n,
      "PqTlsn.Circuit.HybridH1.hybridH1_eval")) ++
  [("app_stage_sha384", PqTlsn.Circuit.Stages384.app384Prog, "PqTlsn.Circuit.Stages384.app384_eval"),
   ("key_update_sha384", PqTlsn.Circuit.Stages384.keyUpdate384Prog, "PqTlsn.Circuit.Stages384.keyUpdate384_eval")] ++
  ([(4, 1), (4, 2), (5, 3), (5, 4)].map fun (k, n) =>
    (s!"handshake_mlkem_sha384_n{n + 1}_k{k + 2}", PqTlsn.Circuit.Stages384.hs384Prog k n,
      "PqTlsn.Circuit.Stages384.hs384_eval")) ++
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
    -- Each committed file must be byte-identical to the re-emitted text and must parse
    -- (`parseCircuit`, `parseProg`, whose round trips are `parse_renderCircuit` and
    -- `parse_renderProg`) to the Lean term its theorem is about; each call of a program must
    -- name an artifact whose circuit is the call's callee.
    let mut ok := true
    for (name, C, _) in artifacts do
      let path := s!"{dir}/{name}.xorand"
      let text ← try pure (some (← IO.FS.readFile path)) catch _ => pure none
      match text with
      | none => IO.eprintln s!"{path}: missing"; ok := false
      | some t =>
        let same := t == renderCircuit C
        let parsed := decide (parseCircuit t = some C)
        if same && parsed && C.Wf then IO.println s!"{path}: matches; parses to the Lean circuit" else
          IO.eprintln s!"{path}: bytes {same}, parse {parsed}, well-formed {C.Wf}"; ok := false
    for (name, P, _) in programs do
      let path := s!"{dir}/{name}.prog"
      let text ← try pure (some (← IO.FS.readFile path)) catch _ => pure none
      match text with
      | none => IO.eprintln s!"{path}: missing"; ok := false
      | some t =>
        let same := t == renderProg P
        let parsed := decide (parseProg t = some (skeleton P))
        let callees := P.calls.all fun c =>
          (c.name.toList.all fun ch => ch != ' ' && ch != '\n') &&
            artifacts.any fun (n, C, _) => n == c.name && decide (C = c.callee)
        if same && parsed && callees && P.Wf then IO.println s!"{path}: matches; parses to the Lean program" else
          IO.eprintln s!"{path}: bytes {same}, parse {parsed}, callees {callees}, well-formed {P.Wf}"; ok := false
    return if ok then 0 else 1
  | _ => IO.eprintln "usage: pqtlsn-circuit-emit (emit | check) DIR"; return 2
