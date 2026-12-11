#!/bin/sh
# Build the release binaries of one target: `pqtlsn` (crates/pqtlsn-cli) and `pqtlsn-sol` (sol/client).
#
#   release/build.sh TARGET OUTDIR
#
# The one recipe for the release workflow (.github/workflows/release.yml) and for anyone checking its
# bytes (docs/RELEASES.md). Writes OUTDIR/pqtlsn-TARGET[.exe] and OUTDIR/pqtlsn-sol-TARGET[.exe].
#
# What makes the bytes depend on the source alone, and not on where or when they were built:
# - the pinned toolchain (rust-toolchain below; zig for the Linux targets, ZIG below), `--locked`;
# - one codegen unit, fat LTO, symbols stripped (`CARGO_PROFILE_RELEASE_*`, the same for both
#   workspaces);
# - one source path: the build reads the checkout through the symlink /tmp/pqtlsn-release-src.
#   Cargo hashes a path package that lies outside its workspace (sol/ takes crates/ as ../../crates)
#   by its absolute path, and that hash orders the code in the binary; through one fixed path the
#   hash is the same wherever the checkout is (on Windows the checkout's own path, docs/RELEASES.md);
# - every build path remapped: the source to /pqtlsn, CARGO_HOME to /cargo, the target directory to
#   /target, for rustc (`--remap-path-prefix`) and for the C compilers of aws-lc-sys and ring
#   (`-ffile-prefix-map`; not for MSVC's cl.exe, see docs/RELEASES.md);
# - SOURCE_DATE_EPOCH (the commit's time), for any tool that would stamp the time;
# - Linux: musl, statically linked, compiled and linked by zig's clang for both architectures from
#   any x86_64 or aarch64 Linux host, so CI and a build box use the same C compiler, libc and linker;
# - macOS: the target directory read through the symlink /tmp/pqtlsn-release-target too (ld64's
#   LC_UUID hashes the object paths);
# - Windows: the static CRT and link.exe /Brepro (no timestamp in the PE header).
set -eu

target=${1:?usage: release/build.sh TARGET OUTDIR}
out=${2:?usage: release/build.sh TARGET OUTDIR}
root=$(cd "$(dirname "$0")/.." && pwd)
toolchain=nightly-2026-06-21
: "${SOURCE_DATE_EPOCH:=$(git -C "$root" log -1 --format=%ct)}"
export SOURCE_DATE_EPOCH
cargo_home=${CARGO_HOME:-$HOME/.cargo}
target_dir=${CARGO_TARGET_DIR:-$root/target}
case "$target" in
  *-apple-darwin)
    # ld64 derives the binary's LC_UUID from the paths of the objects it links, so two target
    # directories give two UUIDs (and two code signatures) for the same code: link through one
    # fixed path, as the source is read through one.
    mkdir -p "$target_dir"
    target_dir=$(cd "$target_dir" && pwd)
    ln -sfn "$target_dir" /tmp/pqtlsn-release-target
    target_dir=/tmp/pqtlsn-release-target
    ;;
esac
export CARGO_TARGET_DIR="$target_dir"
mkdir -p "$out"
out=$(cd "$out" && pwd)
case "$target" in
  *-windows-msvc) src=$root ;;
  *)
    # One release build per machine at a time: the link is the build's source path.
    src=/tmp/pqtlsn-release-src
    ln -sfn "$root" "$src"
    ;;
esac

# rustc flags, 0x1f-separated so that a path with spaces stays one argument.
us=$(printf '\037')
flags="--remap-path-prefix=$src=/pqtlsn${us}--remap-path-prefix=$root=/pqtlsn${us}--remap-path-prefix=$cargo_home=/cargo${us}--remap-path-prefix=$target_dir=/target"
cflags="-ffile-prefix-map=$src=/pqtlsn -ffile-prefix-map=$root=/pqtlsn -ffile-prefix-map=$cargo_home=/cargo -ffile-prefix-map=$target_dir=/target"
ext=
build=build
case "$target" in
  *-linux-musl)
    flags="$flags${us}-Ctarget-feature=+crt-static"
    build=zigbuild
    ;;
  *-apple-darwin)
    # ar and ld64 write no dates into archives and objects.
    export ZERO_AR_DATE=1
    ;;
  *-windows-msvc)
    flags="$flags${us}-Ctarget-feature=+crt-static${us}-Clink-arg=/Brepro"
    cflags=
    ext=.exe
    ;;
  *) echo "release/build.sh: no recipe for $target" >&2; exit 2 ;;
esac
export CARGO_ENCODED_RUSTFLAGS="$flags"
export CFLAGS="$cflags" CXXFLAGS="$cflags"
# The build's own commit, for `pqtlsn --version` (unset outside a git checkout: the binary then says so).
if [ -z "${PQTLSN_BUILD_COMMIT:-}" ]; then
  PQTLSN_BUILD_COMMIT=$(git -C "$root" rev-parse HEAD 2>/dev/null || true)
fi
export PQTLSN_BUILD_COMMIT

# The release profile of both workspaces, overridden the same way for each.
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_STRIP=true \
  CARGO_PROFILE_RELEASE_DEBUG=false CARGO_PROFILE_RELEASE_INCREMENTAL=false CARGO_INCREMENTAL=0

run() {
  # $1: the workspace's manifest under $src, $2: package, $3: binary. The manifest path is given as
  # is: Cargo does not resolve the link, so every path it hashes starts with $src.
  cargo "+$toolchain" "$build" --manifest-path "$1" --locked --release --target "$target" -p "$2" --bin "$3"
  cp "$target_dir/$target/release/$3$ext" "$out/$3-$target$ext"
}
run "$src/Cargo.toml" pqtlsn-cli pqtlsn
# The Solana client is its own workspace (sol/Cargo.toml) with its own lock file; it shares the
# target directory, which only means the two workspaces' artifacts sit side by side.
run "$src/sol/Cargo.toml" pqtlsn-sol-client pqtlsn-sol
cd "$out" && for f in "pqtlsn-$target$ext" "pqtlsn-sol-$target$ext"; do
  if command -v sha256sum >/dev/null; then sha256sum "$f"; else shasum -a 256 "$f"; fi
done
