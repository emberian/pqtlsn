#!/usr/bin/env python3
"""Every Lean declaration a document cites is one the Lean builds print axioms for.

Usage: ci/lean_citations.py DOC...

The Lean jobs run `ci/lean_axioms.py`, which requires each `#print axioms NAME` of
`lean/PqTlsn/Axioms.lean` and `lean-games/PqTlsnGames/Axioms.lean` to resolve to exactly one
declaration resting on the standard axioms. This check closes the loop on the prose side: every
Lean name a document cites in backticks must be one of those NAMEs (or a dot-separated suffix of
one, or a namespace of one), so a citation can neither name a declaration that does not exist nor
one the axiom gate does not cover. It reads text only and needs no Lean build.

A backticked span is a Lean citation when it is
* a dotted name whose first part is capitalised (`PqTlsn.Circuit.Release.mask_eval`,
  `MlKemShares.shares_are_mlkem`, `X25519.sk_le_x25519`), file names excepted;
* an undotted name ending in `_eval`; or
* an undotted compound name (with `_` or an inner capital) that is the last part of a `theorem`
  or `lemma` declared under `lean/` or `lean-games/` (so `sk_le` must be printed, not merely
  declared).
Names from other repositories are cited unqualified and are none of these.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
AXIOMS = [ROOT / "lean/PqTlsn/Axioms.lean", ROOT / "lean-games/PqTlsnGames/Axioms.lean"]
SOURCES = [ROOT / "lean/PqTlsn", ROOT / "lean-games/PqTlsnGames"]
FILE_SUFFIX = re.compile(r"\.(md|toml|rs|lean|json|mjs|js|py|sh|txt|log|html|lock|prog|xorand|yml|so|pqtlsn)$")
IDENT = r"[A-Za-z_][A-Za-z0-9_']*"
DOTTED = re.compile(rf"[A-Z][A-Za-z0-9_']*(?:\.{IDENT})+")
UNDOTTED = re.compile(IDENT)
# A compound name (`sk_le`, `toRq_mul`), not a word that a theorem also happens to be called.
COMPOUND = re.compile(r"_|[a-z][A-Z]")
# The standard axioms are cited by name too.
AXIOM_NAMES = {"propext", "Classical.choice", "Quot.sound"}


def printed() -> set[str]:
    names = set()
    for f in AXIOMS:
        names |= set(re.findall(r"^\s*#print\s+axioms\s+(\S+)\s*$", f.read_text(encoding="utf-8"), re.M))
    return names


def declared_last_parts() -> set[str]:
    parts = set()
    for d in SOURCES:
        for f in d.rglob("*.lean"):
            for m in re.finditer(rf"^\s*(?:@\[[^\]]*\]\s*)?(?:private\s+|protected\s+)?(?:theorem|lemma)\s+({IDENT}(?:\.{IDENT})*)",
                                 f.read_text(encoding="utf-8"), re.M):
                parts.add(m.group(1).rsplit(".", 1)[-1])
    return parts


def resolves(cited: str, names: set[str]) -> bool:
    for n in names:
        if n == cited or n.endswith("." + cited):
            return True
        # A namespace: `PqTlsn.Circuit.RespCheck` is a prefix of a printed name, after any prefix.
        head = n.rsplit(".", 1)[0]
        if head == cited or head.endswith("." + cited):
            return True
    return False


def citations(text: str, decls: set[str]) -> list[tuple[int, str]]:
    out = []
    for m in re.finditer(r"`([^`\n]+)`", text):
        span = m.group(1)
        line = text.count("\n", 0, m.start()) + 1
        if DOTTED.fullmatch(span) and not FILE_SUFFIX.search(span):
            out.append((line, span))
        elif UNDOTTED.fullmatch(span) and (span.endswith("_eval") or (span in decls and COMPOUND.search(span))):
            out.append((line, span))
    return out


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    names = printed()
    decls = declared_last_parts()
    errors, count = [], 0
    for doc in argv:
        for line, span in citations(pathlib.Path(doc).read_text(encoding="utf-8"), decls):
            count += 1
            if span not in AXIOM_NAMES and not resolves(span, names):
                errors.append(f"{doc}:{line}: `{span}` is not a declaration the Lean axiom files print")
    for e in errors:
        print(f"lean citations: {e}", file=sys.stderr)
    if errors:
        return 1
    print(f"lean citations: ok ({count} citations in {len(argv)} documents, {len(names)} printed declarations)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
