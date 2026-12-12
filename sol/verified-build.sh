#!/usr/bin/env bash
# sol/verified-build.sh: build sol-pqtlsn's mainnet programs with solana-verify (the Solana verified-build
# tool) from a commit of the public repository, print their executable hashes, and print the commands the
# upgrade authority runs on mainnet day. It deploys nothing, signs nothing and sends nothing to any cluster
# or registry: the commands it prints are for a person to run.
#
#   sol/verified-build.sh <commit> [workdir]        (sol/DEPLOY.md, "Verified build")
#
# Needs docker (the build image is linux/amd64: on Apple silicon it runs emulated) and
# `cargo install solana-verify --version 0.6.1 --locked`. Environment:
#   PQTLSN_REPO   the repository to clone (default: the public one; a local path builds the same bytes
#                 for the same commit, since only the commit's files reach the container)
#   SVB_DOCKER_MEMORY_LIMIT, SVB_DOCKER_CPU_LIMIT   solana-verify's container limits (e.g. 16g and 8)
set -euo pipefail

REPO_URL=https://github.com/emberian/pqtlsn
REPO=${PQTLSN_REPO:-$REPO_URL}
# Agave 4.0.2's image: cargo-build-sbf 4.0.0, platform-tools v1.53 (rustc 1.89.0), as sol/DEPLOY.md builds.
# solana-verify picks it from `[workspace.metadata.cli] solana` in sol/Cargo.toml; a commit without that
# table gets it by digest (--base-image), and then the on-chain record names the digest.
SOLANA_VERSION=4.0.2
IMAGE=solanafoundation/solana-verifiable-build@sha256:1c2a8ddf40e4b59dae120826224b0ed3a84cb1a348e52febf34210c3c6dee0ea
MAINNET_BASE=8MbybwHzHwHD1GKVx1RrnaHtGUE59E6VXcKVi3MdDhPP
AUTHORITY=9WzXc4RnZuaNdSGyDzKsF71ALyFmCTAT1h5mMJCW9zsB
# library name|program keypair (as DEPLOY.md names it)|program id; the consumer's and payments' are placeholders
PROGRAMS=(
  "pqtlsn_sol_program|~/keys/sol-pqtlsn-mainnet-program.json|$MAINNET_BASE"
  "pqtlsn_sol_consumer|<consumer program keypair>|<consumer program id>"
  "pqtlsn_escrow|<payments program keypair>|<payments program id>"
)

f2() { local r=${1#*|}; echo "${r%%|*}"; }
f3() { echo "${1##*|}"; }

[ $# -ge 1 ] || { sed -n '2,15p' "$0"; exit 2; }
C=$1
command -v solana-verify >/dev/null || { echo "solana-verify not found: cargo install solana-verify --version 0.6.1 --locked" >&2; exit 1; }
[ "$(solana-verify --version)" = "solana-verify 0.6.1" ] || echo "warning: $(solana-verify --version), not the 0.6.1 this script was checked with" >&2

W=${2:-/tmp/pqtlsn-verified-$C}
[ ! -e "$W" ] || { echo "$W exists: every build starts from a fresh clone; remove it or name another" >&2; exit 1; }
M=$W/pqtlsn
mkdir -p "$W/deploy"
git clone --quiet "$REPO" "$M"
git -C "$M" checkout --quiet --detach "$C"
C=$(git -C "$M" rev-parse HEAD)

# The build image: by the commit's workspace metadata, or by digest.
image_args=()
if grep -q '^\[workspace\.metadata\.cli\]' "$M/sol/Cargo.toml"; then
  v=$(sed -n '/^\[workspace\.metadata\.cli\]/,/^\[/s/^solana *= *"\(.*\)"/\1/p' "$M/sol/Cargo.toml")
  [ "$v" = "$SOLANA_VERSION" ] || { echo "sol/Cargo.toml names Solana $v; this script pins $SOLANA_VERSION" >&2; exit 1; }
else
  image_args=(--base-image "$IMAGE")
fi

# The applications read the base program fixed at build (sol/wire/src/deployment.rs): the cluster table's
# first deployed program, or SOL_PQTLSN_BASE_PROGRAM. A commit whose table names mainnet's program builds
# them for mainnet by default; any other commit is given the variable through cargo's --config, which
# solana-verify passes on and records with the build's arguments.
app_args=()
if ! sed -n '/^pub const MAINNET: Cluster/,/^};/p' "$M/sol/wire/src/cluster.rs" | grep -q "program: Some(\"$MAINNET_BASE\")"; then
  app_args=(--config "env.SOL_PQTLSN_BASE_PROGRAM=\"$MAINNET_BASE\"")
fi

echo "commit $C"
echo "image  ${image_args[*]:-from sol/Cargo.toml [workspace.metadata.cli] solana = \"$SOLANA_VERSION\"}"
for p in "${PROGRAMS[@]}"; do
  lib=${p%%|*}
  extra=()
  [ "$lib" = pqtlsn_sol_program ] || extra=(${app_args[@]+"${app_args[@]}"})
  # The mount is the repository's root, not sol/: the programs depend on crates outside sol/ (crates/*).
  env -u SOL_PQTLSN_DREGG_MINT -u SOL_PQTLSN_BUILDER -u SOL_PQTLSN_BASE_PROGRAM -u PQTLSN_TEST_ROOT_PROGRAM \
    solana-verify build --library-name "$lib" --workspace-path "$M/sol" ${image_args[@]+"${image_args[@]}"} --arch v3 "$M" \
    -- --ignore-rust-version ${extra[@]+"${extra[@]}"} 2>&1 | tee "$W/build-$lib.log" | tail -n 3
  cp "$M/sol/target/deploy/$lib.so" "$W/deploy/"
done
# The container wrote sol/target as root; give it back.
docker run --rm -v "$M/sol:/s" "$IMAGE" chown -R "$(id -u):$(id -g)" /s/target

python3 "$M/sol/mainnet.py" so "$W/deploy/pqtlsn_sol_program.so"
python3 - "$MAINNET_BASE" "$W/deploy/pqtlsn_sol_consumer.so" "$W/deploy/pqtlsn_escrow.so" <<'EOF'
import sys
A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
n = 0
for ch in sys.argv[1]:
    n = n * 58 + A.index(ch)
want = n.to_bytes(32, "big")
for f in sys.argv[2:]:
    ok = want in open(f, "rb").read()
    print(("ok  " if ok else "BAD ") + f.rsplit("/", 1)[1] + (" reads base program " if ok else " does not hold base program ") + sys.argv[1])
    if not ok:
        sys.exit(1)
EOF

echo
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -c1-64; }
printf '%-20s %8s  %-64s  %s\n' library bytes "executable hash (solana-verify get-executable-hash)" "SHA-256 of the file"
for p in "${PROGRAMS[@]}"; do
  lib=${p%%|*}; f=$W/deploy/$lib.so
  printf '%-20s %8s  %-64s  %s\n' "$lib" "$(wc -c < "$f" | tr -d ' ')" "$(solana-verify get-executable-hash "$f")" "$(sha256 "$f")"
done

scfg='-C ~/keys/solana-mainnet.yml'; vcfg='-c ~/keys/solana-mainnet.yml'
uargs="--workspace-path sol${image_args[*]:+ ${image_args[*]}} --arch v3"
cat <<EOF

# ---- mainnet day (printed, not run): deploy these bytes, then record the build -------------------------
# 1. Deploy the files of $W/deploy (sol/DEPLOY.md, "3. Deploy"):
EOF
for p in "${PROGRAMS[@]}"; do
  lib=${p%%|*}; key=$(f2 "$p")
  echo "solana $scfg program deploy $W/deploy/$lib.so --program-id $key \\"
  echo "  --upgrade-authority <path to the ${AUTHORITY:0:8}… keypair> --fee-payer ~/keys/mainnet-payer.json \\"
  echo "  --with-compute-unit-price <µlamports> --use-rpc --max-sign-attempts 50"
done
cat <<EOF
# 2. Record each build on-chain, signed by the upgrade authority, which pays the record's rent and fee
#    (\`solana-verify export-pda-tx --uploader $AUTHORITY\` with the same arguments prints the transaction
#    unsigned instead). It rebuilds from the public repository in the same image and writes nothing unless the
#    hash equals the deployed program's:
EOF
for p in "${PROGRAMS[@]}"; do
  lib=${p%%|*}; id=$(f3 "$p")
  extra=""
  [ "$lib" = pqtlsn_sol_program ] || [ ${#app_args[@]} -eq 0 ] || extra=" --config 'env.SOL_PQTLSN_BASE_PROGRAM=\"$MAINNET_BASE\"'"
  echo "solana-verify $vcfg verify-from-repo --program-id $id $REPO_URL --commit-hash $C \\"
  echo "  --library-name $lib $uargs --keypair <path to the ${AUTHORITY:0:8}… keypair> -- --ignore-rust-version$extra"
done
cat <<EOF
# 3. Ask OtterSec's verifier (https://verify.osec.io, chosen by the cluster's genesis) to rebuild from the record:
EOF
for p in "${PROGRAMS[@]}"; do
  echo "solana-verify $vcfg remote submit-job --program-id $(f3 "$p") --uploader $AUTHORITY"
done
cat <<EOF

# ---- anyone, afterwards (read-only) ---------------------------------------------------------------------
solana-verify -um get-program-hash <program id>      # the deployed bytes' hash: the table above
solana-verify -um get-program-pda --program-id <program id> --signer $AUTHORITY   # the commit and arguments recorded
solana-verify -um remote get-status --program-id <program id>   # OtterSec's verdict
sol/verified-build.sh $C   # rebuild it yourself and compare the table
EOF
