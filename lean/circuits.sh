#!/bin/sh
# Emit or check the Lean-authored circuits that pqtlsn-mpc loads.
#   ./circuits.sh emit   rewrite crates/pqtlsn-mpc/artifacts/*.xorand and SHA256SUMS
#   ./circuits.sh check  fail unless re-emission is byte-identical to the committed files and
#                        every committed file matches its pin
set -eu
cd "$(dirname "$0")"
ART=../crates/pqtlsn-mpc/artifacts
lake build pqtlsn-circuit-emit >/dev/null
case "${1:-}" in
  emit)
    # Pin exactly the files the emitter wrote (not whatever else sits in the directory).
    files=$(.lake/build/bin/pqtlsn-circuit-emit emit "$ART" | awk '{print $1}' | xargs -n1 basename)
    (cd "$ART" && shasum -a 256 $files > SHA256SUMS && cat SHA256SUMS) ;;
  check)
    .lake/build/bin/pqtlsn-circuit-emit check "$ART"
    (cd "$ART" && shasum -a 256 -c SHA256SUMS) ;;
  *) echo "usage: $0 emit|check" >&2; exit 2 ;;
esac
