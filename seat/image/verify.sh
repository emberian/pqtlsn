#!/bin/bash
# Rebuild a released seat image from its commit and compare it with the history (RELEASES.json):
#
#   seat/image/verify.sh <deployment> <commit>
#
# Needs no cloud account: an x86_64 Linux machine with git, python3, curl, ar, tar, xz and rustup.
# The build is build.sh's release variant: the commit's export and nothing else. Run it from a
# checkout of that commit (a release is built by the commit's own recipe). Exit status 0: the same
# image; 1: it differs; 2: that commit is not a listed release (the hashes built are printed).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd -P)"
[ $# = 2 ] || { sed -n '2,9p' "$0" >&2; exit 2; }
dep="$1"
commit="$(git -C "$here" rev-parse --verify --quiet "$2^{commit}")" || { echo "no commit $2 in this repository" >&2; exit 2; }
python3 "$here/releases.py" lint
SEAT_VARIANT=release SEAT_DEPLOYMENT="$dep" SEAT_COMMIT="$commit" "$here/build.sh" >&2
python3 "$here/releases.py" check "$dep" "$commit" "$here/target/out/$dep"
