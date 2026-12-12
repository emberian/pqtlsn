#!/usr/bin/env python3
"""What README.md says the proofs and CI cover is what they cover.

Usage: ci/readme_proofs.py

`ci/lean_citations.py` checks that every Lean name the README cites exists and is axiom-audited;
this checks the other direction and the figures, reading text only (no Lean build):
* every theorem `lean/EmitCircuits.lean` names for an emitted stage program (its `programs`) is
  cited in the README's "Machine-checked" section, so a stage Lean proves is not left out of the
  list or described as a Rust composition;
* the decryption-failure exponents the README quotes are those `DecodeFailure.honest_fail_numbers`
  states: all eight in "Machine-checked", and ML-KEM-768 and ML-KEM-1024 at two and three parties
  in "Known limits";
* every end-to-end case `.github/workflows/ci.yml` selects by name (`--test T -- CASE`) is named in
  the README's "What CI checks" and is a test of `T`.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def section(text: str, heading: str) -> str:
    start = text.index(heading + "\n") + len(heading) + 1
    level = heading.split(" ", 1)[0]
    end = text.find("\n" + level + " ", start)
    return text[start:] if end < 0 else text[start:end]


def cited(text: str, name: str) -> bool:
    return re.search(rf"`(?:[\w.]*\.)?{re.escape(name)}`", text) is not None


def main() -> int:
    readme = read("README.md")
    machine = section(readme, "## Machine-checked")
    errors = []

    emitter = read("lean/EmitCircuits.lean")
    programs = emitter[emitter.index("\ndef programs") : emitter.index("\ndef main")]
    theorems = sorted(set(re.findall(r'"(PqTlsn\.[\w.]+)"\)', programs)))
    if not theorems:
        errors.append("lean/EmitCircuits.lean: no theorem found in `programs`")
    for t in theorems:
        if not cited(machine, t.rsplit(".", 1)[1]):
            errors.append(f"README.md Machine-checked does not cite `{t.rsplit('.', 1)[1]}` ({t}, an emitted stage program's theorem)")

    statement = read("lean-games/PqTlsnGames/DecodeFailure.lean").split("theorem honest_fail_numbers ", 1)[1].split(":= by", 1)[0]
    bound = {(kem, int(n)): e for n, kem, e in re.findall(r"¬ Good (\d) m \(Wof (mlkem\d+) .*?≤ 2 \^ \(-(\d+) : ℤ\)", statement)}
    want = [bound.get((kem, n)) for kem in ("mlkem768", "mlkem1024") for n in (2, 3, 4, 5)]
    if None in want:
        errors.append(f"DecodeFailure.honest_fail_numbers: expected eight bounds, read {bound}")
    else:
        line = next((p for p in machine.split("\n  - ") if "honest_fail_numbers" in p), "")
        quoted = re.findall(r"`2\^-(\d+)`", line)
        if quoted != want:
            errors.append(f"README.md Machine-checked: decryption-failure exponents {quoted} are not the theorem's {want}")
        limits = section(readme, "## Known limits")
        para = next((p for p in limits.split("\n- ") if "honest_fail_numbers" in p), "")
        quoted = re.findall(r"`2\^-(\d+)`", para)[:4]
        if quoted != [bound[("mlkem768", 2)], bound[("mlkem768", 3)], bound[("mlkem1024", 2)], bound[("mlkem1024", 3)]]:
            errors.append(f"README.md Known limits: decryption-failure exponents {quoted} are not the theorem's two- and three-party ones")

    ci = section(readme, "### What CI checks").split("Not run by CI", 1)[0]
    for test, case in re.findall(r"--test (\w+) -- (\w+)\s*$", read(".github/workflows/ci.yml"), re.M):
        if not cited(ci, case):
            errors.append(f"README.md What CI checks does not name `{case}`, which ci.yml runs from --test {test}")
        if not any(re.search(rf"\bfn {case}\(", f.read_text(encoding="utf-8")) for f in ROOT.glob(f"crates/*/tests/{test}.rs")):
            errors.append(f"ci.yml selects {case} from --test {test}, which has no such test")

    for e in errors:
        print(f"readme proofs: {e}", file=sys.stderr)
    if errors:
        return 1
    print(f"readme proofs: ok ({len(theorems)} stage theorems cited, decryption-failure bounds as proved, CI cases named)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
