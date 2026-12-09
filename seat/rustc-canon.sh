#!/bin/sh
# RUSTC_WRAPPER of seat/build.sh: for every wasm32 unit, replace Cargo's `-C metadata` with a hash of
# what the unit is (crate name, package version, crate type, cfgs, manifest directory relative to
# the checkout or the cargo home). Cargo's own hash folds in its dependencies' hashes, and those of
# build scripts and proc-macros include the host triple, so without this the crate disambiguators,
# and with them the order of functions and constants in the output, differ between an
# aarch64-darwin and an x86_64-linux build of the same sources. Host units are left alone: they
# run at build time and are not in the output. Needs SEAT_ROOT and SEAT_CARGO_HOME.
set -eu
# macOS drops DYLD_* when it runs /bin/sh, and rust-lld finds the toolchain's libLLVM through it.
export DYLD_FALLBACK_LIBRARY_PATH="$SEAT_TOOLCHAIN_LIB${DYLD_FALLBACK_LIBRARY_PATH:+:$DYLD_FALLBACK_LIBRARY_PATH}"
rustc="$1"; shift
case " $* " in *" --target wasm32-unknown-unknown "*|*" --target=wasm32-unknown-unknown "*) ;; *) exec "$rustc" "$@" ;; esac
dir="${CARGO_MANIFEST_DIR:-}"
case "$dir" in "$SEAT_ROOT"/*) dir="/pqtlsn/${dir#"$SEAT_ROOT"/}" ;; "$SEAT_CARGO_HOME"/*) dir="/cargo/${dir#"$SEAT_CARGO_HOME"/}" ;; esac
key="$dir ${CARGO_PKG_VERSION:-}"
prev=""
for a in "$@"; do
  case "$prev" in --crate-name|--crate-type|--cfg|--edition) key="$key $prev=$a" ;; esac
  case "$a" in --edition=*|--crate-type=*) key="$key $a" ;; esac
  prev="$a"
done
canon="$(printf '%s' "$key" | (sha256sum 2>/dev/null || shasum -a 256) | cut -c1-16)"
# Rebuild the argument list with the canonical metadata.
n=$#; i=0; skip=0
for a in "$@"; do
  i=$((i + 1))
  if [ "$skip" = 1 ]; then skip=0; set -- "$@" "metadata=$canon"; continue; fi
  case "$a" in
    -C) case "$(eval echo \${$((i + 1))})" in metadata=*) skip=1 ;; esac; set -- "$@" "$a" ;;
    -Cmetadata=*) set -- "$@" "-Cmetadata=$canon" ;;
    *) set -- "$@" "$a" ;;
  esac
done
shift "$n"
exec "$rustc" "$@"
