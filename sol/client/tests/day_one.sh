#!/usr/bin/env bash
# The five day-one transcripts of the split (docs: SPLIT_SPEC section 5, "Day one"), run for real on
# a validator on this machine:
#   (a) pqtlsn notarize + verify --body    (b) pqtlsn-sol local up, ask, show
#   (c) seat create + seat run             (d) prover run answering a checked pool request
#   (e) lockfile attest, keep, verify
# Each step checks what it printed; the script exits non-zero at the first wrong answer.
#
# Needs: the release binaries (cargo build --release -p pqtlsn-cli; cd sol && cargo build --release
# -p pqtlsn-sol-client), the programs in sol/target/deploy (cargo-build-sbf of sol/program and the
# applications built with SOL_PQTLSN_BASE_PROGRAM set to the local base program's keypair address:
# `pqtlsn-sol local up` prints the line when one is missing), an Agave 4.5 solana-test-validator (PQTLSN_SOL_VALIDATOR, else the one on
# PATH), python3, and network access to api.kraken.com and crates.io.
#
# Everything it writes is in one scratch directory (DAY_ONE_DIR, else a new one under TMPDIR),
# including PQTLSN_SOL_HOME: it never reads or writes ~/.config/pqtlsn-sol. What it starts it stops
# by PID file (`pqtlsn-sol local down`, and the second seat's PID file).
set -euo pipefail

R=$(cd "$(dirname "$0")/../../.." && pwd)
P=${PQTLSN:-$R/target/release/pqtlsn}
S=${PQTLSN_SOL:-$R/sol/target/release/pqtlsn-sol}
W=${DAY_ONE_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/day-one.XXXXXX")}
mkdir -p "$W"
export PQTLSN_SOL_HOME="$W/home"
unset PQTLSN_SOL_PROFILE PQTLSN_SOL_PROFILES
URL=https://api.kraken.com/0/public/Time

for b in "$P" "$S"; do [ -x "$b" ] || { echo "day_one: no $b (build it first)" >&2; exit 2; }; done

step() { printf '\n== %s\n' "$*"; }
fail() { echo "day_one: FAILED: $*" >&2; exit 1; }
# expect FILE PATTERN: the file holds the (extended) pattern.
expect() { grep -Eq -- "$2" "$1" || { echo "--- $1:" >&2; cat "$1" >&2; fail "$1 lacks /$2/"; }; }
# field FILE KEY: the value of KEY in the one JSON object FILE holds.
field() { python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1]))[sys.argv[2]]; print(v if not isinstance(v,(dict,list)) else json.dumps(v))' "$1" "$2"; }

SEAT2_PID="$W/seat-second.pid"
cleanup() {
  if [ -f "$SEAT2_PID" ]; then kill "$(cat "$SEAT2_PID")" 2>/dev/null || true; rm -f "$SEAT2_PID"; fi
  "$S" local down >/dev/null 2>&1 || true
}
trap cleanup EXIT

step "(a) notarize a page with the notary in this process, and read it back"
"$P" notarize "$URL" --disclose -o "$W/r.pqtlsn" >"$W/a.out" 2>"$W/a.err" || { cat "$W/a.err" >&2; fail "(a) notarize"; }
cat "$W/a.err" "$W/a.out"
expect "$W/a.err" 'in this process'
expect "$W/a.out" 'receipt .*r\.pqtlsn'
# Verification needs a trust policy: no --pin is refused. The notary ran in this process with a key
# made for the session, so nothing anyone trusts signed the receipt: --unpinned shows what it claims.
if "$P" verify "$W/r.pqtlsn" >"$W/a.nopin" 2>&1; then fail "(a) a receipt verified with no pin and no --unpinned"; fi
expect "$W/a.nopin" 'no seat key to verify against'
"$P" verify "$W/r.pqtlsn" --unpinned --body - >"$W/a.verify" 2>"$W/a.verify.err" || { cat "$W/a.verify.err" >&2; fail "(a) verify"; }
cat "$W/a.verify.err" "$W/a.verify"
expect "$W/a.verify" '^unpinned: api\.kraken\.com at .*chain valid under the Mozilla roots$'
expect "$W/a.verify.err" 'nothing you trust signed this'
expect "$W/a.verify" '"unixtime":[0-9]+'
# The dash stream is the file mode's summary followed by exactly the body's bytes: nothing added,
# nothing dropped (a field search above would pass with a stray trailing byte).
"$P" verify "$W/r.pqtlsn" --unpinned --body "$W/a.body" >"$W/a.summary" 2>/dev/null || fail "(a) verify --body FILE"
cat "$W/a.summary" "$W/a.body" | cmp -s - "$W/a.verify" || fail "(a) verify --body - is not the summary and then the body's bytes"
# A tampered receipt is refused, and says so with a non-zero exit.
python3 -I -c 'import sys; b=bytearray(open(sys.argv[1],"rb").read()); b[len(b)//2]^=1; open(sys.argv[2],"wb").write(b)' "$W/r.pqtlsn" "$W/bad.pqtlsn"
if "$P" verify "$W/bad.pqtlsn" --unpinned >"$W/a.bad" 2>&1; then fail "(a) a tampered receipt verified"; fi

step "(b) a local cluster; ask it for a web value; read the answer"
"$S" local up | tee "$W/b.up"
expect "$W/b.up" '^validator http://127\.0\.0\.1:'
expect "$W/b.up" '^programs base [1-9A-HJ-NP-Za-km-z]{32,44}'
expect "$W/b.up" '^seat mine serving at '
"$S" --yes --json ask "$URL" --pointer /result/unixtime --type number --keep >"$W/b.ask.json" 2>"$W/b.ask.err" || { cat "$W/b.ask.err" "$W/b.ask.json" >&2; fail "(b) ask"; }
cat "$W/b.ask.err"
REQ=$(field "$W/b.ask.json" request)
[ "$(field "$W/b.ask.json" state)" = FULFILLED ] || fail "(b) ask: not FULFILLED: $(cat "$W/b.ask.json")"
VALUE=$(field "$W/b.ask.json" value)
case "$VALUE" in ''|*[!0-9]*) fail "(b) ask: the value is not a unix time: $VALUE" ;; esac
"$S" show "$REQ" | tee "$W/b.show"
expect "$W/b.show" "^request $REQ FULFILLED, settled"
expect "$W/b.show" "asked +https://api\.kraken\.com/0/public/Time +/result/unixtime as number"
expect "$W/b.show" "answer +\"$VALUE\""
# A self-proving request allows either engine (its requester is its prover).
expect "$W/b.show" "^  engines any: .*attempt 0$"
"$S" --json show "$REQ" >"$W/b.show.json"
[ "$(field "$W/b.show.json" settled)" = True ] || fail "(b) show --json: not settled"
# The receipt verifies against the request account the chain holds, its seat key pinned to the
# serving seat's key the request recorded at Commit (not the seat's account, which may close).
RECEIPT=$(field "$W/b.ask.json" receipt)
"$S" verify "$RECEIPT" --request "$REQ" --body - 2>"$W/b.verify.err" | tee "$W/b.verify"
cat "$W/b.verify.err"
expect "$W/b.verify.err" "^valid: api\.kraken\.com at .*keys pinned by the key of seat [1-9A-HJ-NP-Za-km-z]{32,44} that the request account recorded\); chain valid under the Mozilla roots; response bound by request $REQ"
expect "$W/b.verify" '"unixtime":'
"$S" --json verify "$RECEIPT" --request "$REQ" >"$W/b.verify.json"
python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1]))["verdict"]; sys.exit(0 if (v["accepted"], v["keys"], v["chain"], v["response_bound"]) == (True, "pinned", "valid", True) else 1)' "$W/b.verify.json" || fail "(b) verify --json: $(cat "$W/b.verify.json")"
"$S" request close "$REQ" | tee "$W/b.close"
if "$S" show "$REQ" >"$W/b.gone" 2>&1; then fail "(b) a closed request still shows"; fi
expect "$W/b.gone" 'no account there'
# A mistyped option is refused before anything is sent (the survey's --prover-fe).
if "$S" ask "$URL" --pointer /result/unixtime --seat-fe 5 >"$W/b.typo" 2>&1; then fail "(b) a mistyped option was accepted"; fi

step "(c) run a seat"
"$S" seat create --name second --listen 127.0.0.1:47911 --server api.kraken.com | tee "$W/c.create"
expect "$W/c.create" '^seat [1-9A-HJ-NP-Za-km-z]{32,44} created'
for f in link.seed release.seed; do
  m=$(stat -f '%Lp' "$PQTLSN_SOL_HOME/local/seat-second/$f" 2>/dev/null || stat -c '%a' "$PQTLSN_SOL_HOME/local/seat-second/$f")
  [ "$m" = 600 ] || fail "(c) $f has mode $m, not 600"
done
nohup "$S" seat run second >"$W/c.run.log" 2>&1 </dev/null & echo $! >"$SEAT2_PID"
for _ in $(seq 1 60); do grep -q 'serving on' "$W/c.run.log" && break; sleep 0.5; done
cat "$W/c.run.log"
expect "$W/c.run.log" 'serving on 127\.0\.0\.1:47911 for api\.kraken\.com'
kill "$(cat "$SEAT2_PID")"; rm -f "$SEAT2_PID"

step "(d) run a prover that answers a pool request"
# A pool request made with the defaults is checked: tags+close if the server ended its answer to
# the request with close_notify, else tags (the client sends the request once to see). Its fees are
# the stock floors for its template under the check (the seat's entry names none), printed with
# how each is made.
"$S" --yes --json request create "$URL" --pointer /result/unixtime --type number --pool --seat mine >"$W/d.create.json" 2>"$W/d.create.err"
cat "$W/d.create.err"
POOL=$(field "$W/d.create.json" request)
CHECK=$(field "$W/d.create.json" check)
case "$CHECK" in tags|tags+close) ;; *) fail "(d) a pool request made with the defaults is checked, not $CHECK" ;; esac
expect "$W/d.create.err" "answered 1 request under TLS_(AES_128_GCM|CHACHA20_POLY1305)_SHA256 in [0-9]+ records, [0-9]+ B, (ending with|ending without) close_notify"
# The stock floors under the check, of the suite the probe chose (AES-128-GCM where the server
# completes it: seat 86, prover 88; else ChaCha20-Poly1305: 108, 110), and 4.2 for the template's KiB.
expect "$W/d.create.err" '^fees for 1 request, a [0-9]+ B template, checked: seat (90\.2 DREGG \(min_fee_checked_aes128 86|112\.2 DREGG \(min_fee_checked 108) \+ 1 started KiB of template × min_fee_per_kb 4\.2\); prover (92\.2 DREGG \(min_fee_checked_aes128 88|114\.2 DREGG \(min_fee_checked 110) \+ 1 started KiB of template × min_fee_per_kb 4\.2\)$'
# A fresh prover key holds no DREGG: it passes the request over (its commitment posts a bond)
# rather than spend a session it could not commit.
"$S" --keypair "$W/prover.json" prover run --rounds 1 >"$W/d.fresh" 2>&1 || true
cat "$W/d.fresh"
expect "$W/d.fresh" "$POOL  passed over: its commitment posts a bond of"
# The payer's daemon, priced above the fee under the check (both suites' checked floors), passes it over too.
cp "$PQTLSN_SOL_HOME/profiles.toml" "$W/profiles.saved"
printf '\n[local.prover]\nmin_fee_checked = 5000000000\nmin_fee_checked_aes128 = 5000000000\n' >>"$PQTLSN_SOL_HOME/profiles.toml"
"$S" prover run --rounds 1 >"$W/d.priced" 2>&1 || true
cat "$W/d.priced"
expect "$W/d.priced" "$POOL  passed over: prover fee (92\\.2|114\\.2) DREGG below 5,004\\.2 DREGG \\(min_fee_checked(_aes128)? 5,000 \\+ 1 started KiB"
# The stock daemon (no [prover] section: the stock floors, a bond up to 395.64 DREGG) answers it at
# the fee the client offered by default; its bond comes back at the settlement.
cp "$W/profiles.saved" "$PQTLSN_SOL_HOME/profiles.toml"
"$S" prover run --rounds 6 --every-s 3 | tee "$W/d.prover"
expect "$W/d.prover" "$POOL  answered for "
"$S" --json show "$POOL" >"$W/d.show.json"
[ "$(field "$W/d.show.json" state)" = FULFILLED ] || fail "(d) the pool request is $(field "$W/d.show.json" state)"
[ "$(field "$W/d.show.json" check)" = "$CHECK" ] || fail "(d) show names another check"
# A pool request allows only the authenticated engine, and its template is in its template buffer,
# which a stranger read and sent.
[ "$(field "$W/d.show.json" engines)" = authenticated-only ] || fail "(d) a pool request allows $(field "$W/d.show.json" engines)"
"$S" show "$POOL" | tee "$W/d.show"
expect "$W/d.show" "^  engines authenticated only: .*struck from it +attempt 0$"
expect "$W/d.show" '^  sends +"GET /0/public/Time HTTP/1\.1" \([0-9]+ B template in [1-9A-HJ-NP-Za-km-z]{32,44}\)$'

step "(e) the watchtower: attest a program's dependency closure"
# The subject: the example consumer, which `local up` deploys upgradeable by the payer.
SUBJECT=$(grep -Eo 'consumer [1-9A-HJ-NP-Za-km-z]{32,44}' "$W/b.up" | cut -d' ' -f2)
[ -n "$SUBJECT" ] || fail "(e) local up deployed no consumer program to attest"
cat >"$W/Cargo.lock" <<'EOF'
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "demo"
version = "0.1.0"
dependencies = [
 "itoa",
]

[[package]]
name = "itoa"
version = "1.0.19"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4"
EOF
"$S" lockfile attest --subject "$SUBJECT" --lockfile "$W/Cargo.lock" --quorum 1 --bounty 400 | tee "$W/e.attest"
expect "$W/e.attest" 'OPEN, 1 crates\.io entr'
"$S" lockfile keep --subject "$SUBJECT" --rounds 1 | tee "$W/e.keep"
expect "$W/e.keep" '^itoa 1\.0\.19 .*FULFILLED'
"$S" lockfile verify --subject "$SUBJECT" --lockfile "$W/Cargo.lock" | tee "$W/e.verify"
expect "$W/e.verify" '^verified: every entry attested'
# One checksum byte changed: refused, non-zero.
sed 's/3bd1574e/3bd1574f/' "$W/Cargo.lock" >"$W/Cargo.bad.lock"
if "$S" lockfile verify --subject "$SUBJECT" --lockfile "$W/Cargo.bad.lock" >"$W/e.bad" 2>&1; then fail "(e) a changed lockfile verified"; fi

step "day one: all five transcripts ran (scratch: $W)"
