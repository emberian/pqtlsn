#!/bin/bash
# Rebuild a released seat image from its commit and compare it with the history (RELEASES.json):
#
#   seat/image/verify.sh <deployment> <commit>
#
# Needs no cloud account: an x86_64 Linux machine with git, python3, curl, ar, tar, xz and rustup.
# Run it from a checkout of the newest main: the history read is this checkout's, which lists releases
# made after it was written. The build is the commit's own: build.sh's release variant, run from a clone
# of this repository checked out at that commit (seat/image/target/verify/<commit>), which builds the
# commit's export and nothing else. releases.py check compares seat.efi, RTMR2 and RTMR1 (from the
# disk's GPT, under each listed platform's firmware) and prints the image hash. Exit status 0: the same
# image; 1: it differs; 2: that commit is not a listed release (the hashes built are printed).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd -P)"
[ $# = 2 ] || { sed -n '2,12p' "$0" >&2; exit 2; }
dep="$1"
root="$(cd "$here/../.." && pwd -P)"
commit="$(git -C "$root" rev-parse --verify --quiet "$2^{commit}")" || { echo "no commit $2 in this repository" >&2; exit 2; }
python3 "$here/releases.py" lint
clone="$here/target/verify/$commit"
rm -rf "$clone"
mkdir -p "$here/target/verify" "$here/target/dl"
git clone -q --no-checkout "$root" "$clone"
git -C "$clone" -c advice.detachedHead=false checkout -q --detach "$commit"
# The downloads are shared: build.sh checks each against the commit's pins.txt before use.
mkdir -p "$clone/seat/image/target"
ln -s "$here/target/dl" "$clone/seat/image/target/dl"
SEAT_VARIANT=release SEAT_DEPLOYMENT="$dep" SEAT_COMMIT="$commit" "$clone/seat/image/build.sh" >&2
out="$clone/seat/image/target/out/$dep"
# The boot disk's GPT (measured into RTMR1), from the commit's own mkdisk.py, for a commit whose build.sh does
# not write it.
[ -f "$out/gpt.bin" ] || python3 -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import mkdisk; open(sys.argv[2], "wb").write(mkdisk.gpt()[0])' \
  "$clone/seat/image" "$out/gpt.bin"
python3 "$here/releases.py" check "$dep" "$commit" "$out"
