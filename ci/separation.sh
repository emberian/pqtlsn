#!/usr/bin/env bash
# The notary's workspace (/Cargo.toml) has no path into sol-pqtlsn: no package of the sol side, no
# Solana crate, no manifest under sol/. With a release binary built, it also names none of them.
# Usage: ci/separation.sh [path/to/target/release/pqtlsn]
set -euo pipefail
cd "$(dirname "$0")/.."
bad=$(cargo metadata --format-version 1 --locked | python3 -c '
import json, re, sys
m = json.load(sys.stdin)
sol = m["workspace_root"] + "/sol/"
for p in m["packages"]:
    if re.match(r"^(pqtlsn-sol|pqtlsn-attest$|pqtlsn-sbf-crypto$|solana-|pinocchio)", p["name"]) or p["manifest_path"].startswith(sol):
        print(p["name"], p["manifest_path"])')
if [ -n "$bad" ]; then echo "the notary workspace reaches the sol side:"; echo "$bad"; exit 1; fi
if [ $# -gt 0 ]; then
    n=$(strings "$1" | grep -ciE 'solana|sol-pqtlsn|jorts|lamport' || true)
    if [ "$n" != 0 ]; then echo "$1 names the sol side $n times:"; strings "$1" | grep -iE 'solana|sol-pqtlsn|jorts|lamport' | head; exit 1; fi
fi
echo "separation: ok"
