#!/usr/bin/env bash
# The notary's workspace (/Cargo.toml) has no path into sol-pqtlsn: no package of the sol side, no
# Solana crate, no manifest under sol/. With a release binary built, it also names none of them.
#
# Usage: ci/separation.sh [-p PACKAGE]... [path/to/target/release/pqtlsn]
#
# Without -p the whole workspace is held to it. With -p, the normal and build dependency closure
# of each PACKAGE named (on every target platform; dev-dependencies are a test's, not the
# package's) is held to it, so one crate can be kept separate while another is not yet.
set -euo pipefail
cd "$(dirname "$0")/.."
packages=()
binary=
while [ $# -gt 0 ]; do
    case "$1" in
        -p) [ $# -ge 2 ] || { echo "-p needs a package name" >&2; exit 2; }; packages+=("$2"); shift 2 ;;
        -*) echo "unknown option $1" >&2; exit 2 ;;
        *) binary=$1; shift ;;
    esac
done
bad=$(cargo metadata --format-version 1 --locked | python3 -c '
import json, re, sys
m = json.load(sys.stdin)
sol = m["workspace_root"] + "/sol/"
by_id = {p["id"]: p for p in m["packages"]}
def banned(p):
    return re.match(r"^(pqtlsn-sol|pqtlsn-attest$|pqtlsn-sbf-crypto$|solana-|pinocchio)", p["name"]) or p["manifest_path"].startswith(sol)
roots = sys.argv[1:]
if not roots:
    reach = list(by_id)
else:
    members = {by_id[i]["name"]: i for i in m["workspace_members"]}
    missing = [r for r in roots if r not in members]
    if missing:
        print("no workspace package named", *missing)
        sys.exit(0)
    deps = {n["id"]: [d["pkg"] for d in n["deps"] if any(k["kind"] in (None, "build") for k in d["dep_kinds"])] for n in m["resolve"]["nodes"]}
    reach, todo = set(), [members[r] for r in roots]
    while todo:
        i = todo.pop()
        if i not in reach:
            reach.add(i)
            todo.extend(deps.get(i, []))
for i in sorted(reach):
    p = by_id[i]
    if banned(p):
        print(p["name"], p["manifest_path"])' "${packages[@]+"${packages[@]}"}")
if [ -n "$bad" ]; then echo "the notary side reaches the sol side${packages[*]+ (${packages[*]})}:"; echo "$bad"; exit 1; fi
if [ -n "$binary" ]; then
    # A binary that is missing, unreadable or empty, or that `strings` cannot read, is a failure,
    # never "no matches"; only grep's own no-match status (1) is.
    if [ ! -f "$binary" ] || [ ! -r "$binary" ] || [ ! -s "$binary" ]; then echo "$binary: not a readable, non-empty file" >&2; exit 1; fi
    text=$(strings "$binary") || { echo "$binary: strings failed" >&2; exit 1; }
    st=0
    hits=$(printf '%s\n' "$text" | grep -iE 'solana|sol-pqtlsn|jorts|lamport') || st=$?
    if [ "$st" -gt 1 ]; then echo "grep failed ($st)" >&2; exit 1; fi
    if [ "$st" = 0 ]; then echo "$binary names the sol side $(printf '%s\n' "$hits" | wc -l | tr -d ' ') times:"; printf '%s\n' "$hits" | head; exit 1; fi
fi
echo "separation: ok${packages[*]+ (${packages[*]})}"
