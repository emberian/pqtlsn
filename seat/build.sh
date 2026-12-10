#!/bin/sh
# The reproducible build of the seat: the same bytes from the same commit on any machine with the
# pinned toolchain. Prints the SHA-256 the page shows (and that a user compares).
#
#   seat/build.sh            -> seat/web/pqtlsn_seat.wasm, explorer/pqtlsn_extract.wasm
#
# What makes it reproducible: the toolchain is pinned (TOOLCHAIN), dependency versions are the
# workspace's Cargo.lock (--locked), the seat is a member of the main workspace (so Cargo hashes
# its path dependencies relative to one root, not by absolute path), every absolute path rustc
# could embed (this checkout, the cargo home, the toolchain) is remapped to a fixed name, nothing in
# the build is C, crate disambiguators do not depend on the build host (rustc-canon.sh), there is
# no debug information, and the `seat` profile is one codegen unit.
set -eu
TOOLCHAIN="${TOOLCHAIN:-nightly-2026-06-21}"
# Physical paths (pwd -P): rustc sees them, so a symlinked checkout or /tmp would escape the remap.
here="$(cd "$(dirname "$0")" && pwd -P)"
root="$(cd "$here/.." && pwd -P)"
cargo_home="$(cd "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)"
sysroot="$(rustc +"$TOOLCHAIN" --print sysroot)"
export CARGO_TARGET_DIR="$here/target"
export RUSTFLAGS="--remap-path-prefix=$root=/pqtlsn --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$sysroot=/rust -C link-arg=--max-memory=4294967296 -C link-arg=-zstack-size=8388608 -C debuginfo=0 ${SEAT_RUSTFLAGS:-}"
export SOURCE_DATE_EPOCH=0
# Host-independent crate disambiguators (rustc-canon.sh says why).
export RUSTC_WRAPPER="$here/rustc-canon.sh" SEAT_ROOT="$root" SEAT_CARGO_HOME="$cargo_home" SEAT_TOOLCHAIN_LIB="$sysroot/lib"
# Cargo does not fingerprint RUSTC_WRAPPER or every flag above: when the recipe changes, start the
# wasm32 outputs of this build's own target directory afresh rather than mix two recipes.
sum() { (sha256sum 2>/dev/null || shasum -a 256) | cut -d' ' -f1; }
recipe="$(cat "$here/build.sh" "$here/rustc-canon.sh" | sum) $TOOLCHAIN $(printf '%s' "$RUSTFLAGS" | sum)"
stamp="$CARGO_TARGET_DIR/seat-recipe"
if [ "$(cat "$stamp" 2>/dev/null)" != "$recipe" ]; then rm -rf "$CARGO_TARGET_DIR/wasm32-unknown-unknown"; fi
mkdir -p "$CARGO_TARGET_DIR"
cd "$root"
cargo +"$TOOLCHAIN" build --locked --profile seat --target wasm32-unknown-unknown -p pqtlsn-seat
# The explorer's extractor (explorer/wasm: pqtlsn-sol-extract, the program's own) by the same
# recipe, in its own invocation so that nothing about the seat's build changes.
cargo +"$TOOLCHAIN" build --locked --profile seat --target wasm32-unknown-unknown -p pqtlsn-explorer-extract
printf '%s' "$recipe" > "$stamp"
cp "$CARGO_TARGET_DIR/wasm32-unknown-unknown/seat/pqtlsn_seat.wasm" "$here/web/pqtlsn_seat.wasm"
cp "$CARGO_TARGET_DIR/wasm32-unknown-unknown/seat/pqtlsn_explorer_extract.wasm" "$root/explorer/pqtlsn_extract.wasm"
if command -v sha256sum >/dev/null; then sha256sum "$here/web/pqtlsn_seat.wasm" "$root/explorer/pqtlsn_extract.wasm"; else shasum -a 256 "$here/web/pqtlsn_seat.wasm" "$root/explorer/pqtlsn_extract.wasm"; fi
