import Lean

/-!
# `.olean`-Verified Lean 4 → LaTeX Theorem Extractor (`PqTlsn`)

Loads the compiled `.olean` environment of `PqTlsn`, inspects each target
`ConstantInfo.thmInfo` directly in the Lean 4 kernel environment, derives its
defining module file from `env.getModuleFor?`, verifies via `Lean.collectAxioms`
that every theorem depends ONLY on standard foundational axioms (`propext`,
`Classical.choice`, `Quot.sound` — zero `sorryAx`, zero `ofReduceBool`, zero
custom axioms), attaches the hand-labelled class tag (`[Mechanized]` vs.
`[Mechanized-Def]`), and emits `paper/generated_theorems.tex`.
-/

open Lean Meta

private def allowedAxioms : List Name :=
  [`propext, `Classical.choice, `Quot.sound]

/-- `(texMacroName, fullDeclName, handLabelledKindTag)`.
The defining Lean module is derived from the kernel environment via `env.getModuleFor?`. -/
private def targetTheorems : List (String × Name × String) :=
  [ -- One-shot key share
    ("LeanThmOneShot",
      `PqTlsn.OneShotKeyShare.at_most_one_answer, "Mechanized"),
    -- Local rounding & decode circuits
    ("LeanThmRoundSix",
      `PqTlsn.LocalRounding.rounded_six, "Mechanized"),
    ("LeanThmRoundSeven",
      `PqTlsn.LocalRounding.rounded_seven, "Mechanized"),
    ("LeanThmRoundThreeSix",
      `PqTlsn.LocalRounding.rounded3_k6, "Mechanized"),
    ("LeanThmRoundFourSeven",
      `PqTlsn.LocalRounding.rounded4_k7, "Mechanized"),
    ("LeanThmRoundFiveSeven",
      `PqTlsn.LocalRounding.rounded5_k7, "Mechanized"),
    ("LeanThmRoundSixTight",
      `PqTlsn.LocalRounding.rounded_six_tight, "Mechanized"),
    ("LeanThmRoundSevenTight",
      `PqTlsn.LocalRounding.rounded_seven_tight, "Mechanized"),
    ("LeanThmDecodeTwo",
      `PqTlsn.Circuit.Decode.decode_n2_k6, "Mechanized"),
    ("LeanThmDecodeFive",
      `PqTlsn.Circuit.Decode.decode_n5_k7, "Mechanized"),
    -- Whole-stage TLS 1.3 & release & resumption circuits
    ("LeanThmHandshakeEval",
      `PqTlsn.Circuit.Handshake.handshake_eval, "Mechanized"),
    ("LeanThmHybridEval",
      `PqTlsn.Circuit.Hybrid.hybrid_eval, "Mechanized"),
    ("LeanThmAppStageEval",
      `PqTlsn.Circuit.AppStage.appStage_eval, "Mechanized"),
    ("LeanThmSatsCommitEval",
      `PqTlsn.Circuit.AppStage.satsCommit_eval, "Mechanized"),
    ("LeanThmMaskEval",
      `PqTlsn.Circuit.Release.mask_eval, "Mechanized"),
    ("LeanThmReleaseEval",
      `PqTlsn.Circuit.Release.release_eval, "Mechanized"),
    ("LeanThmPadCommitEval",
      `PqTlsn.Circuit.Release.padCommit_eval, "Mechanized"),
    ("LeanThmMaskedCommitEval",
      `PqTlsn.Circuit.Release.maskedCommit_eval, "Mechanized"),
    ("LeanThmResumpOuter",
      `PqTlsn.Circuit.Resumption.outer_eval, "Mechanized"),
    ("LeanThmResumpInner",
      `PqTlsn.Circuit.Resumption.inner_eval, "Mechanized"),
    ("LeanThmReqTagEval",
      `PqTlsn.Circuit.RequestTag.reqTag_eval, "Mechanized"),
    ("LeanThmRespRecordEval",
      `PqTlsn.Circuit.RespCheck.respRecord_eval, "Mechanized"),
    ("LeanThmGcmRecordEval",
      `PqTlsn.Circuit.GcmCheck.gcm_record_eval, "Mechanized"),
    -- Concise Garbled RAM over ChaCha20 SATS_0
    ("LeanThmGramSatsZeroExp",
      `PqTlsn.ConciseGarbledRam.sats0_chacha_share_is_concise_gram_encoding, "Mechanized-Def"),
    ("LeanThmGramUnmask",
      `PqTlsn.ConciseGarbledRam.concise_table_unmask_eq, "Mechanized-Def"),
    ("LeanThmGramDpfInner",
      `PqTlsn.ConciseGarbledRam.dpf_inner_product_eq_table, "Mechanized-Def"),
    ("LeanThmGramOverlayCorrect",
      `PqTlsn.ConciseGarbledRam.concise_gram_overlay_read_write_correct, "Mechanized"),
    ("LeanThmGramDedup",
      `PqTlsn.ConciseGarbledRam.sorted_overlay_dedup_preserves_lookup, "Mechanized"),
    ("LeanThmGramOverlayRefine",
      `PqTlsn.ConciseGarbledRam.epochOverlayLookup_eq_overlayLookup, "Mechanized"),
    ("LeanThmTriFreeXor",
      `PqTlsn.ConciseGarbledRam.trigram_free_xor_invariant, "Mechanized"),
    ("LeanThmTriBufJoin",
      `PqTlsn.ConciseGarbledRam.trigram_buffer_join_invariant, "Mechanized"),
    ("LeanThmTriAndId",
      `PqTlsn.ConciseGarbledRam.trigram_and_identity, "Mechanized-Def"),
    ("LeanThmTriMacForgery",
      `PqTlsn.ConciseGarbledRam.trigram_mac_forgery_bound, "Mechanized"),
    ("LeanThmGramInitRatio",
      `PqTlsn.ConciseGarbledRam.concise_init_64x_smaller_than_epigram, "Mechanized-Def"),
    ("LeanThmGramSublinear",
      `PqTlsn.ConciseGarbledRam.sublinear_comm_bound, "Mechanized-Def"),
    ("LeanThmGramSublinearConcrete",
      `PqTlsn.ConciseGarbledRam.sublinear_comm_bound_64k_q16, "Mechanized-Def"),
    ("LeanThmGramCwHiding",
      `PqTlsn.ConciseGarbledRam.cw_open_hides_index_and_onpath_seed, "Mechanized"),
    ("LeanThmGramCwBijection",
      `PqTlsn.ConciseGarbledRam.cw_open_index_hiding_bijection, "Mechanized"),
    ("LeanThmGramCwCorrect",
      `PqTlsn.ConciseGarbledRam.cw_open_corrects_lose_child, "Mechanized-Def") ]

private def escapeLeanToTex (s : String) : String :=
  let rec go (cs : List Char) (acc : String) : String :=
    match cs with
    | [] => acc
    | c :: rest =>
      let piece :=
        match c with
        | '\\' => "\\textbackslash{}"
        | '{'  => "\\{"
        | '}'  => "\\}"
        | '_'  => "\\_"
        | '%'  => "\\%"
        | '&'  => "\\&"
        | '#'  => "\\#"
        | '$'  => "\\$"
        | '^'  => "\\textasciicircum{}"
        | '~'  => "\\textasciitilde{}"
        | '<'  => "\\ensuremath{<}"
        | '>'  => "\\ensuremath{>}"
        | '∀'  => "\\ensuremath{\\forall}"
        | '∃'  => "\\ensuremath{\\exists}"
        | '→'  => "\\ensuremath{\\to}"
        | '↑'  => "\\ensuremath{\\uparrow}"
        | '↓'  => "\\ensuremath{\\downarrow}"
        | '↦'  => "\\ensuremath{\\mapsto}"
        | '↔'  => "\\ensuremath{\\leftrightarrow}"
        | '∧'  => "\\ensuremath{\\land}"
        | '∨'  => "\\ensuremath{\\lor}"
        | '¬'  => "\\ensuremath{\\neg}"
        | '≠'  => "\\ensuremath{\\neq}"
        | '≤'  => "\\ensuremath{\\le}"
        | '≥'  => "\\ensuremath{\\ge}"
        | '×'  => "\\ensuremath{\\times}"
        | '·'  => "\\ensuremath{\\cdot}"
        | '⟨'  => "\\ensuremath{\\langle}"
        | '⟩'  => "\\ensuremath{\\rangle}"
        | '⊕'  => "\\ensuremath{\\oplus}"
        | '∘'  => "\\ensuremath{\\circ}"
        | '∈'  => "\\ensuremath{\\in}"
        | '∉'  => "\\ensuremath{\\notin}"
        | 'λ'  => "\\ensuremath{\\lambda}"
        | 'α'  => "\\ensuremath{\\alpha}"
        | 'β'  => "\\ensuremath{\\beta}"
        | 'γ'  => "\\ensuremath{\\gamma}"
        | 'δ'  => "\\ensuremath{\\delta}"
        | 'ε'  => "\\ensuremath{\\varepsilon}"
        | 'θ'  => "\\ensuremath{\\theta}"
        | 'κ'  => "\\ensuremath{\\kappa}"
        | 'μ'  => "\\ensuremath{\\mu}"
        | 'π'  => "\\ensuremath{\\pi}"
        | 'ρ'  => "\\ensuremath{\\rho}"
        | 'σ'  => "\\ensuremath{\\sigma}"
        | 'τ'  => "\\ensuremath{\\tau}"
        | 'φ'  => "\\ensuremath{\\varphi}"
        | 'χ'  => "\\ensuremath{\\chi}"
        | 'ψ'  => "\\ensuremath{\\psi}"
        | 'ω'  => "\\ensuremath{\\omega}"
        | 'Δ'  => "\\ensuremath{\\Delta}"
        | 'Σ'  => "\\ensuremath{\\Sigma}"
        | 'Ω'  => "\\ensuremath{\\Omega}"
        | 'ℤ'  => "\\ensuremath{\\mathbb{Z}}"
        | 'ℕ'  => "\\ensuremath{\\mathbb{N}}"
        | 'ℚ'  => "\\ensuremath{\\mathbb{Q}}"
        | 'ℝ'  => "\\ensuremath{\\mathbb{R}}"
        | '𝔽'  => "\\ensuremath{\\mathbb{F}}"
        | '₀'  => "\\ensuremath{_0}"
        | '₁'  => "\\ensuremath{_1}"
        | '₂'  => "\\ensuremath{_2}"
        | '₃'  => "\\ensuremath{_3}"
        | '₄'  => "\\ensuremath{_4}"
        | '₅'  => "\\ensuremath{_5}"
        | '₆'  => "\\ensuremath{_6}"
        | '₇'  => "\\ensuremath{_7}"
        | '₈'  => "\\ensuremath{_8}"
        | '₉'  => "\\ensuremath{_9}"
        | '⁰'  => "\\ensuremath{^0}"
        | '¹'  => "\\ensuremath{^1}"
        | '²'  => "\\ensuremath{^2}"
        | '³'  => "\\ensuremath{^3}"
        | '⁴'  => "\\ensuremath{^4}"
        | '⁵'  => "\\ensuremath{^5}"
        | '⁶'  => "\\ensuremath{^6}"
        | '⁷'  => "\\ensuremath{^7}"
        | '⁸'  => "\\ensuremath{^8}"
        | '⁹'  => "\\ensuremath{^9}"
        | '⁻'  => "\\ensuremath{^-}"
        | '⁺'  => "\\ensuremath{^+}"
        | 'ᵢ'  => "\\ensuremath{_i}"
        | 'ⱼ'  => "\\ensuremath{_j}"
        | '\n' => "\\\\\n"
        | ' '  => "\\ "
        | _    => String.singleton c
      go rest (acc ++ piece)
  go s.toList ""

private def escapePlainTex (s : String) : String :=
  s.replace "\\" "\\textbackslash{}"
   |>.replace "_" "\\_"
   |>.replace "%" "\\%"
   |>.replace "&" "\\&"
   |>.replace "#" "\\#"

private def stripModulePrefix (s : String) : String :=
  s.replace "PqTlsn.OneShotKeyShare." ""
   |>.replace "PqTlsn.LocalRounding." ""
   |>.replace "PqTlsn.ConciseGarbledRam." ""
   |>.replace "PqTlsn.Circuit.Decode." ""
   |>.replace "PqTlsn.Circuit.Handshake." ""
   |>.replace "PqTlsn.Circuit.Hybrid." ""
   |>.replace "PqTlsn.Circuit.AppStage." ""
   |>.replace "PqTlsn.Circuit.Release." ""
   |>.replace "PqTlsn.Circuit.Resumption." ""
   |>.replace "PqTlsn.Circuit.RequestTag." ""
   |>.replace "PqTlsn.Circuit.RespCheck." ""
   |>.replace "PqTlsn.Circuit.GcmCheck." ""
   |>.replace "PqTlsn.Circuit.XorAnd." ""
   |>.replace "PqTlsn.Circuit.Prog." ""
   |>.replace "PqTlsn.Circuit.Kdf." ""
   |>.replace "PqTlsn.Spec.Kdf." ""
   |>.replace "PqTlsn.Spec.Gcm." ""

private def inspectTheorem (env : Environment) (decl : Name) : IO (Array Name × String) := do
  match env.find? decl with
  | some (.thmInfo info) =>
    let coreCtx : Core.Context := {
      fileName := "<olean-extract>"
      fileMap := FileMap.ofString ""
      options := Options.empty
        |>.setBool `pp.unicode.fun true
        |>.setBool `pp.proofs false
    }
    let coreState : Core.State := { env := env }
    let action : CoreM (Array Name × String) := do
      let axioms ← Lean.collectAxioms decl
      let fmt ← (Meta.ppExpr info.type).run' {} {}
      return (axioms, fmt.pretty 86)
    match ← (action.run coreCtx coreState).toIO' with
    | .ok (res, _) => return res
    | .error e => throw <| IO.userError s!"Failed to inspect {decl}: {← e.toMessageData.toString}"
  | some _ => throw <| IO.userError s!"Declaration {decl} is not a theorem!"
  | none => throw <| IO.userError s!"Declaration {decl} not found in .olean environment!"

private def moduleFileFor (env : Environment) (decl : Name) : IO String := do
  match env.getModuleIdxFor? decl with
  | some modIdx =>
    match env.header.moduleNames[modIdx.toNat]? with
    | some modName =>
      let s := modName.toString
      let rel := if s.startsWith "PqTlsn." then (s.drop 7).toString else s
      return (rel.replace "." "/") ++ ".lean"
    | none => throw <| IO.userError s!"Module index out of bounds for `{decl}`!"
  | none => throw <| IO.userError s!"Could not resolve defining module for `{decl}`!"

unsafe def main (args : List String) : IO Unit := do
  let outPath := args.headD "../paper/generated_theorems.tex"
  initSearchPath (← findSysroot)
  enableInitializersExecution
  let env ← importModules #[{ module := `PqTlsn }] {} (loadExts := true)
  let mut tex := "% AUTO-GENERATED FROM COMPILED .olean FILES BY lean/ExtractPaperTex.lean -- DO NOT EDIT BY HAND.\n"
  tex := tex ++ "% Statements, defining modules (env.getModuleFor?), and axiom sets (Lean.collectAxioms) are kernel-derived;\n"
  tex := tex ++ "% [Mechanized] / [Mechanized-Def] class tags are labelled by hand.\n\n"

  let mut tableRows := ""
  for (macroName, declName, kindTag) in targetTheorems do
    let fileName ← moduleFileFor env declName
    let (axioms, rawType) ← inspectTheorem env declName
    for ax in axioms do
      if !allowedAxioms.contains ax then
        throw <| IO.userError s!"DISALLOWED AXIOM `{ax}` in theorem `{declName}`!"
    let cleanType := stripModulePrefix rawType
    let shortName := declName.getString!
    let header := s!"-- [{kindTag}] {fileName}\ntheorem {shortName} :\n  " ++ cleanType.replace "\n" "\n  "
    let escapedBody := escapeLeanToTex header
    let axStr :=
      if axioms.isEmpty then "none (constructive)"
      else String.intercalate ", " (axioms.toList.map toString)
    IO.println s!"[OK] [{kindTag}] {fileName} :: {declName} | axioms: [{axStr}]"
    tex := tex ++ s!"\\newcommand\{\\{macroName}}\{\\begin\{leanbox}\n{escapedBody}\n\\end\{leanbox}}\n\n"
    tableRows := tableRows ++
      s!"\\nolinkurl\{{shortName}} & \\nolinkurl\{{fileName}} & [{kindTag}] & \\texttt\{{escapePlainTex axStr}} \\\\\n"

  tex := tex ++ "\\newcommand{\\LeanCoreAxiomTableRows}{%\n" ++ tableRows ++ "}\n"
  IO.FS.writeFile outPath tex
  IO.println s!"Wrote {targetTheorems.length} .olean-verified PqTlsn theorem definitions to {outPath}"
