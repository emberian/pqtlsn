#!/usr/bin/env bash
# A credentialed request on a local validator: a request whose template holds a bearer token as a
# private part, answered by a local HTTPS API that refuses the request without it. Afterwards every
# file the run wrote is scanned for the token: the validator's ledger, every transaction and account,
# the seat's files, a memory image of the seat process, the prover's work directory. README.md beside
# this script says what each step shows.
#
#   sol/demo/credentialed/run.sh [WORKDIR]
#
# Needs the binaries of BUILDING.md step 2 (P, S, SO below; override by environment), an Agave whose
# solana-test-validator, solana and solana-keygen are on PATH (4.5 for v1 transactions), python3 with
# OpenSSL 3.5 or later (ML-KEM groups) and openssl. lldb for the seat's memory image is optional.
set -euo pipefail
R=$(cd "$(dirname "$0")/../../.." && pwd)
D=$R/sol/demo/credentialed
P=${P:-$R/target/release/pqtlsn}
S=${S:-$R/sol/target/release/pqtlsn-sol}
SO=${SO:-$R/sol/target/deploy/pqtlsn_sol_program.so}
RPC_PORT=${RPC_PORT:-28979}
SEAT_PORT=${SEAT_PORT:-47961}
API_PORT=${API_PORT:-8463}
GROUP=${GROUP:-pure}   # hybrid: the API then names its preferred group (MLKEM1024) in EncryptedExtensions
W=${1:-$(mktemp -d -t pqtlsn-credentialed)}
mkdir -p "$W" && cd "$W"
W=$PWD
echo "work directory $W"

# The secret and two public markers. The token lives only in this shell and the processes given it
# (the API, which checks it, and the prover, which sends it); nothing here writes it to a file.
DEMO_TOKEN="demo-secret-$(openssl rand -hex 20)"
DEMO_MARKER="demo-owner-$(openssl rand -hex 8)"   # the API's answer: public, on-chain once opened
DEMO_PUBLIC="demo-public-$(openssl rand -hex 8)"  # in the URL and a header: public request bytes
export DEMO_MARKER DEMO_PUBLIC

stop() {
  for f in seat/daemon.pid server/pid validator.pid; do
    if [ -f "$f" ]; then kill "$(cat "$f")" 2>/dev/null || true; rm -f "$f"; fi
  done
}
trap stop EXIT

# 1. The API: an Ed25519 root of its own and a leaf for localhost, valid from an hour ago (a verifier
#    whose clock is a little behind would otherwise see a certificate from the future).
mkdir -p server
NB=$(python3 -c 'import time; print(time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() - 3600)))')
openssl genpkey -algorithm ed25519 -out server/root.key
openssl req -x509 -new -key server/root.key -subj /CN=demo-root -not_before "$NB" -days 2 -out server/root.pem \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
openssl x509 -in server/root.pem -outform der -out server/root.der
openssl genpkey -algorithm ed25519 -out server/leaf.key
openssl req -new -key server/leaf.key -subj /CN=localhost -out server/leaf.csr
printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > server/leaf.ext
openssl x509 -req -in server/leaf.csr -CA server/root.pem -CAkey server/root.key -CAcreateserial -not_before "$NB" -days 2 \
  -extfile server/leaf.ext -out server/leaf.pem 2>/dev/null
SPKI=$(openssl x509 -in server/leaf.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -r | cut -c1-64)
DEMO_TOKEN=$DEMO_TOKEN nohup python3 -I "$D/bearer_server.py" server/leaf.pem server/leaf.key "$API_PORT" "$DEMO_MARKER" \
  > server/log 2>&1 & echo $! > server/pid
URL=https://localhost:$API_PORT/v1/account?client=$DEMO_PUBLIC
# The API's answer with and without the token, from OpenSSL's client (the system curl may lack ML-KEM).
status() {
  python3 -I -c 'import os, ssl, sys, urllib.request, urllib.error
ctx = ssl.create_default_context(cafile=sys.argv[2]); ctx.set_groups("X25519MLKEM768")
h = {"Authorization": "Bearer " + os.environ["T"]} if os.environ.get("T") else {}
try: print(urllib.request.urlopen(urllib.request.Request(sys.argv[1], headers=h), context=ctx, timeout=5).status)
except urllib.error.HTTPError as e: print(e.code)
except OSError: print("down")' "$URL" server/root.pem
}
for _ in $(seq 50); do [ "$(T= status)" != down ] && break; sleep 0.2; done
echo "API without the token: $(T= status)"
echo "API with the token:    $(T=$DEMO_TOKEN status)"

# 2. A validator with the program, a DREGG-shaped mint and the payer's token account (BUILDING.md step 3).
solana-keygen new --no-bip39-passphrase -so payer.json >/dev/null
solana-keygen new --no-bip39-passphrase -so program.json >/dev/null
PAYER=$(solana-keygen pubkey payer.json); PROG=$(solana-keygen pubkey program.json)
"${LA:-$R/sol/target/release/examples/local_accounts}" --out accounts --owner "$PAYER" > accounts.flags
TOK=$(awk '/token.json/{print $2}' accounts.flags)
# shellcheck disable=SC2046
nohup solana-test-validator --ledger ledger --reset --quiet --rpc-port "$RPC_PORT" --faucet-port $((RPC_PORT + 1)) \
  --gossip-port $((RPC_PORT + 2)) --dynamic-port-range $((RPC_PORT + 3))-$((RPC_PORT + 60)) \
  --bpf-program "$PROG" "$SO" $(cat accounts.flags) > validator.log 2>&1 & echo $! > validator.pid
RPC=http://127.0.0.1:$RPC_PORT
for _ in $(seq 120); do solana -u "$RPC" cluster-version >/dev/null 2>&1 && break; sleep 0.5; done
solana -u "$RPC" airdrop 100 "$PAYER" >/dev/null
C=(--rpc "$RPC" --program "$PROG" --keypair payer.json)

# 3. The seat (BUILDING.md step 4): it serves localhost and trusts the API's root, nothing else.
mkdir -p seat/rel && openssl rand -hex 32 > seat/mldsa.seed && openssl rand -hex 32 > seat/jorts.seed
"$S" create-seat "${C[@]}" --pk "$("$P" notary-key --seed-file seat/jorts.seed --jorts)" \
  --link-key "$("$P" notary-key --seed-file seat/mldsa.seed 2>/dev/null)" > seat/create.log 2>&1
SEAT=$(awk '/^seat /{print $2}' seat/create.log)
cat > seat/daemon.json <<EOF
{ "listen": "127.0.0.1:$SEAT_PORT",
  "identity": { "seed_file": "$W/seat/mldsa.seed", "jorts_seed_file": "$W/seat/jorts.seed" },
  "engines": ["authenticated", "asymmetric"], "servers": ["localhost"], "roots": ["$W/server/root.der"],
  "max_sessions": 1, "memory_budget_mb": 4000,
  "chain": { "rpc": ["127.0.0.1:$RPC_PORT"], "commitment": "confirmed", "program": "$PROG",
             "owner": "$PAYER", "min_seat_fee": 0, "release_dir": "$W/seat/rel",
             "release_cmd": "$S release --rpc $RPC --program $PROG --keypair $W/payer.json --request \"\$PQTLSN_SOL_REQUEST\" --file \"\$PQTLSN_SOL_RELEASE\" >> $W/seat/release.log 2>&1" },
  "log": "$W/seat/daemon.log" }
EOF
nohup "$P" notary-daemon --config seat/daemon.json > seat/stdout.log 2>&1 & echo $! > seat/daemon.pid
for _ in $(seq 100); do nc -z 127.0.0.1 "$SEAT_PORT" 2>/dev/null && break; sleep 0.2; done

# 4. The request, mode A: the requester is its own prover. Authorization is a private part of the
#    template (`--redact-header`); the URL and X-Demo-Client are public. The answer is the API's "owner".
"$P" prove --rpc "127.0.0.1:$RPC_PORT" --confirmed --program "$PROG" --keypair payer.json --sol-client "$S" \
  --seat "$SEAT" --seat-tcp "127.0.0.1:$SEAT_PORT" --token "$TOK" --spki "$SPKI" --url "$URL" \
  --header "Authorization: Bearer $DEMO_TOKEN" --redact-header Authorization --header "X-Demo-Client: $DEMO_PUBLIC" \
  --pointer /owner --type string --group "$GROUP" --roots server/root.der --response-is-public \
  --no-settle --work prove > prove.json 2> prove.err
REQ=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["request"])' prove.json)
echo "request $REQ: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print({k: d[k] for k in d if k in ("state","value","answer")})' prove.json)"
"$S" show --rpc "$RPC" --program "$PROG" --request "$REQ" > show.txt 2>&1 || true
"$P" verify prove/receipt.pqtlsn > verify.txt 2>&1 || true

# 5. Everything on the chain while the request is open: each transaction's bytes and logs, each account.
python3 -I "$D/evidence.py" dump "$RPC" chain-open "$PROG" "$PAYER" "$SEAT" "$REQ" "$TOK"

# 6. The seat's memory, after the session (when lldb may attach to it).
if command -v lldb >/dev/null; then
  mkdir -p seat-core
  lldb -p "$(cat seat/daemon.pid)" --batch -o "process save-core --style modified-memory $W/seat-core/seat.core" \
    > seat-core/lldb.log 2>&1 || true
fi

# 7. Settle and close (the seat's fee, the buffer's and the request's rent), then the chain again.
for _ in $(seq 60); do
  "$S" settle "${C[@]}" --request "$REQ" --prover-token "$TOK" --requester-token "$TOK" --seat-token "$TOK" >> settle.log 2>&1 && break
  sleep 2
done
"$S" close-buffer "${C[@]}" --request "$REQ" >> settle.log 2>&1 || true
"$S" close-request "${C[@]}" --request "$REQ" --token "$TOK" >> settle.log 2>&1 || true
python3 -I "$D/evidence.py" dump "$RPC" chain-closed "$PROG" "$PAYER" "$SEAT" "$REQ" "$TOK"

# 8. Stop everything, then scan every file of the run. The first needle is the token: any hit fails.
stop
DEMO_TOKEN=$DEMO_TOKEN python3 -I "$D/evidence.py" scan "$W" DEMO_TOKEN DEMO_MARKER DEMO_PUBLIC > "$W.scan.txt"
cat "$W.scan.txt"
# The scan is not vacuous: the same search finds the public answer in the request account and the
# public request bytes in the chain and in the seat's memory.
grep -q '^  DEMO_MARKER chain-open/acct-' "$W.scan.txt" || { echo "control failed: the answer is not in the request account"; exit 1; }
grep -q '^  DEMO_PUBLIC chain-open/tx-' "$W.scan.txt" || { echo "control failed: the public URL is in no transaction"; exit 1; }
if [ -s seat-core/seat.core ]; then
  grep -q '^  DEMO_PUBLIC seat-core/' "$W.scan.txt" || { echo "control failed: the public request bytes are not in the seat's memory"; exit 1; }
  [ -n "${KEEP_CORE:-}" ] || rm -f seat-core/seat.core   # about 2 GB; KEEP_CORE=1 keeps it
fi
echo "the token is in none of the $(awk '/^total/{print $2}' "$W.scan.txt") files of the run; the controls are found"
