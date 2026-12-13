import Lean

/-!
# `.olean`-Verified Lean 4 → LaTeX Theorem Extractor (`PqTlsnGames`)

Loads the compiled `.olean` environment of `PqTlsnGames`, inspects each target
`ConstantInfo.thmInfo` directly in the Lean 4 kernel environment, derives its
defining module file from `env.getModuleFor?`, verifies via `Lean.collectAxioms`
that every theorem depends ONLY on standard foundational axioms (`propext`,
`Classical.choice`, `Quot.sound` — zero `sorryAx`, zero `ofReduceBool`, zero
custom axioms), attaches the hand-labelled `[Mechanized]` class tag, and emits
`paper/generated_games_theorems.tex`.
-/

open Lean Meta

private def allowedAxioms : List Name :=
  [`propext, `Classical.choice, `Quot.sound]

/-- `(texMacroName, fullDeclName, handLabelledKindTag)`.
The defining Lean module is derived from the kernel environment via `env.getModuleFor?`. -/
private def targetTheorems : List (String × Name × String) :=
  [ ("LeanThmIndOneCca",
      `PqTlsnGames.ind1cca_le_col, "Mechanized"),
    ("LeanThmUnboundAttack",
      `PqTlsnGames.Toy.unbound_attack_advantage, "Mechanized"),
    ("LeanThmBoundAttackFails",
      `PqTlsnGames.Toy.bound_attack_fails, "Mechanized"),
    ("LeanThmTlsRealSha",
      `PqTlsnGames.MlKem.tls_real_bound_sha256, "Mechanized"),
    ("LeanThmTlsOpenRealSha",
      `PqTlsnGames.MlKem.tls_open_real_bound_sha256, "Mechanized"),
    ("LeanThmMsRealSha",
      `PqTlsnGames.MlKem.ms_real_bound_sha256, "Mechanized"),
    ("LeanThmHybridSkLe",
      `PqTlsnGames.sk_le, "Mechanized"),
    ("LeanThmSharesAreMlKem",
      `PqTlsnGames.MlKemShares.shares_are_mlkem, "Mechanized"),
    ("LeanThmKeygenNoiseExact",
      `PqTlsnGames.MlKemShares.keygen_noise_exact, "Mechanized"),
    ("LeanThmDecodeFailNumbers",
      `PqTlsnGames.DecodeFailure.honest_fail_numbers, "Mechanized") ]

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
  s.replace "PqTlsnGames.MlKemShares." ""
   |>.replace "PqTlsnGames.DecodeFailure." ""
   |>.replace "PqTlsnGames.MlKem." ""
   |>.replace "PqTlsnGames.Toy." ""
   |>.replace "PqTlsnGames." ""
   |>.replace "PqTlsn.Spec.MlKem." ""

private def inspectTheorem (env : Environment) (decl : Name) : IO (Array Name × String) := do
  match env.find? decl with
  | some (.thmInfo info) =>
    let coreCtx : Core.Context := {
      fileName := "<olean-extract-games>"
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
      let rel := if s.startsWith "PqTlsnGames." then (s.drop 12).toString else s
      return (rel.replace "." "/") ++ ".lean"
    | none => throw <| IO.userError s!"Module index out of bounds for `{decl}`!"
  | none => throw <| IO.userError s!"Could not resolve defining module for `{decl}`!"

unsafe def main (args : List String) : IO Unit := do
  let outPath := args.headD "../paper/generated_games_theorems.tex"
  initSearchPath (← findSysroot)
  enableInitializersExecution
  let env ← importModules #[{ module := `PqTlsnGames }] {} (loadExts := true)
  let mut tex := "% AUTO-GENERATED FROM COMPILED .olean FILES BY lean-games/ExtractGamesTex.lean -- DO NOT EDIT BY HAND.\n"
  tex := tex ++ "% Statements, defining modules (env.getModuleFor?), and axiom sets (Lean.collectAxioms) are kernel-derived;\n"
  tex := tex ++ "% [Mechanized] class tags are labelled by hand.\n\n"

  let mut tableRows := ""
  for (macroName, declName, kindTag) in targetTheorems do
    let fileName ← moduleFileFor env declName
    let (axioms, rawType) ← inspectTheorem env declName
    for ax in axioms do
      if !allowedAxioms.contains ax then
        throw <| IO.userError s!"DISALLOWED AXIOM `{ax}` in theorem `{declName}`!"
    let cleanType := stripModulePrefix rawType
    let shortName := declName.getString!
    let header := s!"-- [{kindTag}] lean-games/{fileName}\ntheorem {shortName} :\n  " ++ cleanType.replace "\n" "\n  "
    let escapedBody := escapeLeanToTex header
    let axStr :=
      if axioms.isEmpty then "none (constructive)"
      else String.intercalate ", " (axioms.toList.map toString)
    IO.println s!"[OK] [{kindTag}] lean-games/{fileName} :: {declName} | axioms: [{axStr}]"
    tex := tex ++ s!"\\newcommand\{\\{macroName}}\{\\begin\{leanbox}\n{escapedBody}\n\\end\{leanbox}}\n\n"
    tableRows := tableRows ++
      s!"\\nolinkurl\{{shortName}} & \\nolinkurl\{{("lean-games/" ++ fileName)}} & [{kindTag}] & \\texttt\{{escapePlainTex axStr}} \\\\\n"

  tex := tex ++ "\\newcommand{\\LeanGamesAxiomTableRows}{%\n" ++ tableRows ++ "}\n"
  IO.FS.writeFile outPath tex
  IO.println s!"Wrote {targetTheorems.length} .olean-verified PqTlsnGames theorem definitions to {outPath}"
