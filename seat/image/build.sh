#!/bin/bash
# The reproducible build of the seat's boot image: a UKI (systemd-stub + kernel + initrd + cmdline) whose
# initrd holds a static `pqtlsn-sol`, the image's description and the seat's profiles file. The same bytes
# from the same tree on any x86_64 Linux machine with python3, curl, ar, tar and xz. See README.md.
#
#   SEAT_DEPLOYMENT=<name> seat/image/build.sh   -> seat/image/target/out/<name>/{pqtlsn-sol,initrd.cpio,seat.efi,SHA256SUMS,measure.*,gpt.bin,inputs.txt}
#
# <name> is a directory of deployments/: the image's description (image.toml: which profiles the TD
# runs, how many seat identities of each, the session pool they share), the profiles file
# (profiles.toml: for each, the cluster, the program, the RPC provider, and the seat entry `attested`)
# and the roots the RPC providers' certificates must chain to (rpc-roots/*.der). All go into the
# measured initrd (/etc/pqtlsn-sol/), so each deployment directory is its own image.
#
# A published image is a COMMIT's: the release build (the default) exports ${SEAT_COMMIT:-HEAD} with
# `git archive` and builds that export and nothing else: the Rust source, and this directory's
# recipe (rootfs/, cmdline, pins.txt, deployments/, the scripts). Whatever the working tree around
# it holds is not in the image. It refuses to run unless this very script is that commit's.
#
# SEAT_VARIANT=dev builds the same recipe from the working tree instead, into target/out-dev/<name>:
# for trying a change before it is committed. Its inputs.txt names no commit and it is never
# published (RELEASES.json takes commits only).
#
# SEAT_VARIANT=test (with SEAT_TEST_CONFIG=<the run's profiles.toml>, SEAT_TEST_IMAGE=<the run's image.toml>
# and SEAT_TEST_ROOTFS=<a directory laid over rootfs/>) builds the TEST image of the local end-to-end run (seat/image/e2e) into
# target/out-test, from the working tree: `pqtlsn-sol` with the cargo feature `test-quote-device`
# (quotes signed by a throwaway test PKI, accepted only by a program built with
# `attest-test-root`), QEMU's fw_cfg module, and the run's own configuration and pinned RPC roots.
# The published image is never that: a release build refuses a binary that holds the test quote
# device.
#
# What makes it reproducible: every outside input is pinned by SHA-256 (pins.txt): the kernel, busybox,
# systemd-stub and ukify are Debian packages from a fixed snapshot; the C compiler, binutils and musl are
# one Bootlin toolchain; Rust is one release, installed into this build's own RUSTUP_HOME; crates are
# the sol workspace's Cargo.lock (sol/Cargo.lock, --locked). Every absolute path rustc or gcc could embed (this checkout,
# the cargo home, the target directory, the toolchains) is remapped to a fixed name. The release
# profile is one codegen unit without debug information, stripped. The initrd is an uncompressed newc
# cpio in path order with fixed owners, modes and times (mkcpio.py).
set -euo pipefail
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=0
umask 022

here="$(cd "$(dirname "$0")" && pwd -P)"
root="$(cd "$here/../.." && pwd -P)"
work="$here/target"
dl="$work/dl"
out="$work/out"
mkdir -p "$dl" "$out"
work="$(cd "$work" && pwd -P)"
VARIANT="${SEAT_VARIANT:-release}"
# Where this build's recipe files are: this directory, or (release) the commit's export of it.
img="$here"
commit=""
case "$VARIANT" in
  release)
    commit="$(git -C "$root" rev-parse --verify --quiet "${SEAT_COMMIT:-HEAD}^{commit}")" || {
      echo "a release image is built from a commit of this repository: no commit ${SEAT_COMMIT:-HEAD} here (SEAT_VARIANT=dev builds a working tree)" >&2
      exit 2
    }
    rm -rf "$work/src"
    mkdir -p "$work/src"
    # -m: fresh mtimes, so Cargo never takes an earlier export's outputs at the same path as current.
    git -C "$root" archive --format=tar "$commit" | tar -xmf - -C "$work/src"
    if ! cmp -s "$here/build.sh" "$work/src/seat/image/build.sh"; then
      echo "this build.sh is not the one commit $commit holds: a release is built by the commit's own recipe" >&2
      echo "  (git show $commit:seat/image/build.sh, or check that commit out)" >&2
      exit 1
    fi
    root="$work/src"
    img="$work/src/seat/image"
    # Not under the export, which is made anew each time.
    : "${CARGO_TARGET_DIR:=$work/cargo-target}" ;;
  dev | test) ;;
  *) echo "SEAT_VARIANT is release, dev or test" >&2; exit 2 ;;
esac

RUST_VERSION=1.99.1
RUST_HOST=x86_64-unknown-linux-gnu
TARGET=x86_64-unknown-linux-musl
KVER=6.12.118+deb13-cloud-amd64
CC_DIR=x86-64--musl--stable-2026.08-1
CC_TRIPLE=x86_64-buildroot-linux-musl
# The modules the seat loads, in load order (each one's dependencies come before it): virtio-net for
# KVM, gVNIC for GCP, and the TDX guest driver with configfs-tsm, through which a seat asks for a quote.
MODULES="failover net_failover virtio_net gve configfs tsm tdx-guest"
FEATURES=()
dep=""
case "$VARIANT" in
  release | dev)
    dep="${SEAT_DEPLOYMENT:?name the deployment: SEAT_DEPLOYMENT=<a directory of seat/image/deployments>}"
    case "$dep" in *[!a-z0-9-]* | "") echo "SEAT_DEPLOYMENT: lowercase letters, digits and -" >&2; exit 2 ;; esac
    for f in image.toml profiles.toml; do
      [ -f "$img/deployments/$dep/$f" ] || { echo "no deployment $dep: $img/deployments/$dep/$f" >&2; exit 2; }
    done
    if [ "$VARIANT" = release ]; then out="$work/out/$dep"; else out="$work/out-dev/$dep"; fi
    mkdir -p "$out" ;;
  test)
    : "${SEAT_TEST_CONFIG:?SEAT_VARIANT=test needs SEAT_TEST_CONFIG}" "${SEAT_TEST_IMAGE:?SEAT_VARIANT=test needs SEAT_TEST_IMAGE}" \
      "${SEAT_TEST_ROOTFS:?SEAT_VARIANT=test needs SEAT_TEST_ROOTFS}"
    FEATURES=(--features test-quote-device)
    # The test quote device reads the host's registers from fw_cfg (opt/pqtlsn/test-td).
    MODULES="$MODULES qemu_fw_cfg"
    out="$work/out-test"
    mkdir -p "$out" ;;
esac
# The string attested_seat::TestTd names itself by: no published image may hold it.
TEST_DEVICE_MARK="test-quote-device (test_pki root"

log() { echo "== $*" >&2; }
sha() { sha256sum "$1" | cut -d' ' -f1; }

pin() { awk -v n="$1" '$1 == n { print $2, $3 }' "$img/pins.txt"; }
fetch() { # name -> path of the verified download
  local want url f
  read -r want url < <(pin "$1")
  f="$dl/${url##*/}"
  if [ ! -f "$f" ] || [ "$(sha "$f")" != "$want" ]; then
    log "fetch $url"
    curl -fsSL --retry 3 -o "$f.part" "$url"
    mv "$f.part" "$f"
  fi
  if [ "$(sha "$f")" != "$want" ]; then
    echo "$f: sha256 $(sha "$f"), pinned $want" >&2
    exit 1
  fi
  echo "$f"
}
unpack_deb() { # name -> directory with the package's files
  local deb d
  deb="$(fetch "$1")"
  d="$work/deb/$1"
  rm -rf "$d"
  mkdir -p "$d"
  (cd "$d" && ar x "$deb" && tar -xf data.tar.* && rm -f data.tar.* control.tar.* debian-binary)
  echo "$d"
}

# --- Inputs --------------------------------------------------------------------------------------
kernel_d="$(unpack_deb kernel)"
busybox_d="$(unpack_deb busybox)"
stub_d="$(unpack_deb stub)"
ukify_d="$(unpack_deb ukify)"
pefile_d="$(unpack_deb pefile)"

cc_tar="$(fetch cc)"
if [ ! -x "$work/cc/$CC_DIR/bin/$CC_TRIPLE-gcc" ]; then
  log "unpack $CC_DIR"
  rm -rf "$work/cc"
  mkdir -p "$work/cc"
  tar -xf "$cc_tar" -C "$work/cc"
fi
ccbin="$work/cc/$CC_DIR/bin"

export RUSTUP_HOME="$work/rustup"
rust_tc="$RUSTUP_HOME/toolchains/$RUST_VERSION-$RUST_HOST"
if [ ! -x "$rust_tc/bin/cargo" ] || [ ! -d "$rust_tc/lib/rustlib/$TARGET" ]; then
  log "rust $RUST_VERSION into $RUSTUP_HOME"
  rustup toolchain install "$RUST_VERSION-$RUST_HOST" --profile minimal --target "$TARGET" --no-self-update
fi
# rustup checked each component against the release manifest it fetched; check that its rustc is the
# one the pinned manifest names (rustup keeps its own rewritten copy of the manifest, so compare commits).
rust_manifest="$(fetch rust)"
want_commit="$(awk '/^\[pkg.rustc\]/ { p = 1 } p && /^git_commit_hash/ { gsub(/"/, "", $3); print $3; exit }' "$rust_manifest")"
have_commit="$("$rust_tc/bin/rustc" -vV | awk '/^commit-hash:/ { print $2 }')"
if [ -z "$want_commit" ] || [ "$want_commit" != "$have_commit" ]; then
  echo "rustc is commit $have_commit; the pinned manifest names $want_commit" >&2
  exit 1
fi

# --- The seat binary -----------------------------------------------------------------------------
cargo_home="$(cd "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)"
target_dir="${CARGO_TARGET_DIR:-$root/sol/target}"
mkdir -p "$target_dir"
target_dir="$(cd "$target_dir" && pwd -P)"
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER CARGO_BUILD_RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_TARGET
export CARGO_TARGET_DIR="$target_dir" RUSTC="$rust_tc/bin/rustc"
# rustc and gcc apply the last prefix that matches: the inner of $root and $work goes last.
case "$root" in
  "$work"/*) pairs="$cargo_home=/cargo $target_dir=/target $work=/work $root=/pqtlsn" ;;
  *)         pairs="$cargo_home=/cargo $target_dir=/target $root=/pqtlsn $work=/work" ;;
esac
remap="" cmap=""
for p in $pairs; do remap="$remap --remap-path-prefix=$p"; cmap="$cmap -ffile-prefix-map=$p"; done
export RUSTFLAGS="$remap -C debuginfo=0"
export CC_x86_64_unknown_linux_musl="$ccbin/$CC_TRIPLE-gcc"
export AR_x86_64_unknown_linux_musl="$ccbin/$CC_TRIPLE-ar"
export CFLAGS_x86_64_unknown_linux_musl="$cmap"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$ccbin/$CC_TRIPLE-gcc"
log "cargo build pqtlsn-sol ($TARGET)"
(cd "$root" && "$rust_tc/bin/cargo" build --locked --release --manifest-path sol/Cargo.toml -p pqtlsn-sol-client --bin pqtlsn-sol --target "$TARGET" \
  --config 'profile.release.codegen-units=1' --config 'profile.release.debug=0' \
  --config 'profile.release.strip="symbols"' --config 'profile.release.incremental=false' ${FEATURES[@]+"${FEATURES[@]}"})
bin="$out/pqtlsn-sol"
cp "$target_dir/$TARGET/release/pqtlsn-sol" "$bin.tmp"
mv "$bin.tmp" "$bin"
if "$ccbin/$CC_TRIPLE-readelf" -l "$bin" | grep -q INTERP; then
  echo "$bin asks for a dynamic loader: not static" >&2
  exit 1
fi
if grep -aqF "$TEST_DEVICE_MARK" "$bin"; then
  if [ "$VARIANT" != test ]; then
    echo "$bin holds the test quote device (cargo feature test-quote-device): never a published image" >&2
    exit 1
  fi
elif [ "$VARIANT" = test ]; then
  echo "$bin: the test variant lacks the test quote device" >&2
  exit 1
fi

# --- The initrd ----------------------------------------------------------------------------------
stage="$work/rootfs"
rm -rf "$stage"
mkdir -p "$stage"
cp -R "$img/rootfs/." "$stage/"
mkdir -p "$stage/etc/pqtlsn-sol"
if [ "$VARIANT" = test ]; then
  cp -R "$SEAT_TEST_ROOTFS/." "$stage/"
  cp "$SEAT_TEST_CONFIG" "$stage/etc/pqtlsn-sol/profiles.toml"
  cp "$SEAT_TEST_IMAGE" "$stage/etc/pqtlsn-sol/image.toml"
else
  # The deployment: the image's description, the profiles file, and the roots the RPC providers'
  # certificates chain to.
  cp "$img/deployments/$dep/image.toml" "$stage/etc/pqtlsn-sol/image.toml"
  cp "$img/deployments/$dep/profiles.toml" "$stage/etc/pqtlsn-sol/profiles.toml"
  mkdir -p "$stage/etc/pqtlsn-sol/rpc-roots"
  for r in "$img/deployments/$dep/rpc-roots"/*.der; do
    [ -f "$r" ] && cp "$r" "$stage/etc/pqtlsn-sol/rpc-roots/"
  done
fi
# The seat that goes into the image reads the image's own description and profiles file (and the
# files they name, under the staged root) as its boot will, for every identity the image runs, and
# accepts them, or there is no image: one whose seats stop at their configuration serve nothing
# (review A2). The line it prints (the pool; per deployment the program, the genesis, the RPC hosts,
# the pinned roots' hashes, the identities and their ports) goes into inputs.txt.
image_config="$(env -u PQTLSN_SOL_PROFILE -u PQTLSN_SOL_PROFILES -u PQTLSN_SOL_HOME \
  "$bin" --profiles "$stage/etc/pqtlsn-sol/profiles.toml" seat supervise "$stage/etc/pqtlsn-sol/image.toml" --check-image "$stage")" || {
  echo "the image's seat refuses the image's description or profiles file: no image" >&2
  exit 1
}
mkdir -p "$stage/bin" "$stage/usr/bin" "$stage/proc" "$stage/sys" "$stage/dev" "$stage/run" "$stage/tmp" \
  "$stage/var/lib/pqtlsn-seat" "$stage/lib/modules/$KVER"
cp "$busybox_d/usr/bin/busybox" "$stage/bin/busybox"
ln -s busybox "$stage/bin/sh"
cp "$bin" "$stage/usr/bin/pqtlsn-sol"
python3 - "$kernel_d/usr/lib/modules/$KVER/kernel" "$stage/lib/modules/$KVER" $MODULES <<'EOF'
# Decompress each module (busybox insmod does not read .ko.xz) and check that whatever a module
# depends on is loaded before it.
import lzma, os, sys
src, dst, mods = sys.argv[1], sys.argv[2], sys.argv[3:]
paths = {}
for d, _, fs in os.walk(src):
    for f in fs:
        if f.endswith(".ko.xz"):
            paths[f[:-6]] = os.path.join(d, f)
loaded = set()
for m in mods:
    data = lzma.open(paths[m]).read()
    i = data.find(b"\0depends=")
    deps = [x for x in data[i + 9:data.index(b"\0", i + 1)].decode().split(",") if x] if i >= 0 else []
    missing = [x for x in deps if x.replace("_", "-") not in loaded and x.replace("-", "_") not in loaded]
    if missing:
        sys.exit(f"module {m} needs {missing} loaded first")
    loaded.add(m)
    open(os.path.join(dst, m + ".ko"), "wb").write(data)
EOF
printf '%s\n' $MODULES > "$stage/lib/modules/load-order"
python3 "$img/mkcpio.py" "$stage" "$out/initrd.cpio"

# --- The UKI -------------------------------------------------------------------------------------
cp "$kernel_d/boot/vmlinuz-$KVER" "$out/vmlinuz"
rm -f "$out/seat.efi"
# -S: no site-packages, so the pefile ukify imports is the pinned one on PYTHONPATH. No .osrel: the stub
# would hand it to the kernel as a second, generated cpio, and the initrd the kernel measures (PCR 9)
# would no longer be the .initrd section alone.
PYTHONPATH="$pefile_d/usr/lib/python3/dist-packages" python3 -S -B "$ukify_d/usr/bin/ukify" build \
  --linux="$out/vmlinuz" --initrd="$out/initrd.cpio" \
  --cmdline=@"$img/cmdline" --os-release= --uname="$KVER" \
  --stub="$stub_d/usr/lib/systemd/boot/efi/linuxx64.efi.stub" --output="$out/seat.efi"

# --- What was built, and from what ---------------------------------------------------------------
digest_of() { (cd "$1" && shift && find "$@" -name target -prune -o -type f -print \
  | sort | while IFS= read -r f; do sha256sum "$f"; done | sha256sum | cut -d' ' -f1); }
{
  if [ "$VARIANT" = release ]; then
    echo "source commit $commit"
  else
    echo "source a working tree, not a commit: never published"
  fi
  echo "source tree (crates sol) $(digest_of "$root" crates sol)"
  echo "seat/image recipe $(cd "$img" && digest_of . build.sh cmdline mkcpio.py mkdisk.py measure.py pins.txt rootfs deployments)"
  echo "variant $VARIANT"
  [ -n "$dep" ] && echo "deployment $dep"
  echo "image config $image_config"
  if [ "$VARIANT" = test ]; then
    echo "test config $(sha "$SEAT_TEST_CONFIG")"
    echo "test image $(sha "$SEAT_TEST_IMAGE")"
    echo "test rootfs $(digest_of "$SEAT_TEST_ROOTFS" .)"
  fi
  "$RUSTC" -vV | sed 's/^/rustc: /'
  "$ccbin/$CC_TRIPLE-gcc" --version | head -1 | sed 's/^/cc: /'
  grep -v '^#' "$img/pins.txt" | awk 'NF { print "pin:", $1, $2 }'
} > "$out/inputs.txt"
(cd "$out" && sha256sum pqtlsn-sol initrd.cpio vmlinuz seat.efi > SHA256SUMS)
python3 "$img/measure.py" "$out/seat.efi" > "$out/measure.txt"
python3 "$img/measure.py" "$out/seat.efi" --json > "$out/measure.json"
# The first 34 sectors of mkdisk.py's boot disk: TDVF measures its GPT into RTMR1 (releases.py check, eventlog.py rtmr1).
python3 -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import mkdisk; open(sys.argv[2], "wb").write(mkdisk.gpt()[0])' "$img" "$out/gpt.bin"
cat "$out/inputs.txt" "$out/SHA256SUMS" "$out/measure.txt"
