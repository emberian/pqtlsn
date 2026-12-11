#!/usr/bin/env python3
"""The Lean axiom gate: every declaration an axioms file prints rests on the standard axioms only.

Usage: ci/lean_axioms.py BUILD_LOG AXIOMS_LEAN [--cover FILE]...

BUILD_LOG is the output of `lake build` (which prints, or replays, every `#print axioms`);
AXIOMS_LEAN the file of `#print axioms NAME` lines. It fails unless:

* every NAME in AXIOMS_LEAN has exactly one answer in the log, and that answer names a subset of
  `propext`, `Classical.choice`, `Quot.sound` (or no axiom at all);
* no other answer in the log names anything else (a stray `#print axioms` is held to the same rule);
* the log has no `sorryAx` and no `declaration uses 'sorry'`;
* with `--cover FILE`, every quoted Lean name `"PqTlsn...."` in FILE (the theorems the circuit
  emitter names beside its artifacts) is one of the NAMEs.
"""
import re
import sys

STANDARD = {"propext", "Classical.choice", "Quot.sound"}


def main(argv: list[str]) -> int:
    args, cover = [], []
    it = iter(argv)
    for a in it:
        if a == "--cover":
            cover.append(next(it))
        else:
            args.append(a)
    if len(args) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    log = open(args[0], encoding="utf-8", errors="replace").read()
    printed = re.findall(r"^\s*#print\s+axioms\s+(\S+)\s*$", open(args[1], encoding="utf-8").read(), re.M)
    errors = []
    if not printed:
        errors.append(f"{args[1]} prints no axioms")
    if len(set(printed)) != len(printed):
        errors.append(f"{args[1]} prints a declaration twice")
    answers: dict[str, list[set[str]]] = {}
    for m in re.finditer(r"'([^']+)' depends on axioms: \[([^\]]*)\]", log):
        answers.setdefault(m.group(1), []).append({a.strip() for a in m.group(2).split(",") if a.strip()})
    for m in re.finditer(r"'([^']+)' does not depend on any axioms", log):
        answers.setdefault(m.group(1), []).append(set())
    for name, sets in sorted(answers.items()):
        for s in sets:
            if not s <= STANDARD:
                errors.append(f"{name} depends on {sorted(s - STANDARD)} beyond the standard axioms")
    for name in printed:
        n = len(answers.get(name, []))
        if n != 1:
            errors.append(f"{name}: {n} answers in the build log (expected exactly one)")
    if "sorryAx" in log or "declaration uses 'sorry'" in log:
        errors.append("the build uses sorry")
    for f in cover:
        named = set(re.findall(r'"(PqTlsn\.[A-Za-z0-9_.]+)"', open(f, encoding="utf-8").read()))
        missing = sorted(named - set(printed))
        if not named:
            errors.append(f"{f} names no theorem")
        if missing:
            errors.append(f"{f} names theorems {args[1]} does not print: {missing}")
    for e in errors:
        print(f"lean axioms: {e}", file=sys.stderr)
    if errors:
        return 1
    print(f"lean axioms: ok ({len(printed)} declarations, standard axioms only)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
