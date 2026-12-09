# Building on sol-pqtlsn

You can build on this now. The design is in [`DESIGN.md`](DESIGN.md), with what is built, what is in flight and
what is decided marked as such. Code generated this fast has bugs; when you find one, report it (last section).
Nothing is deployed to a public cluster yet. Everything below runs against a local validator.

## What to depend on, and how

| Piece | Depend on it | How |
|---|---|---|
| `crates/pqtlsn-sol-wire` | yes: it is the single source of every account layout, the statement, the release message and every instruction encoder | `no_std`, no dependencies, no allocation. Read accounts through its offset constants, `account::answer` (query 0's value and the request's policy) and `account::result` (each query's result, also in UNANSWERED); build instruction data with `ix::CreateRequest::encode`, `ix::commit`, `ix::release` and the rest. Never copy an offset or a tag into your own code by hand: the layouts change, and the crate changes with them. |
| [`LAYOUTS.md`](LAYOUTS.md) | as a reference and a change log | generated from the wire crate by `cargo run -q -p pqtlsn-sol-wire --example layouts`; CI fails if it is stale, so every layout change is a diff of that file. |
| `sol/consumer` | as a template to copy | an example consumer program: pins a server, a template, a query, a seat set and a minimum threshold, asks by CPI, reads the answer with no CPI. |
| `sol/client` (`pqtlsn-sol`) | as a tool and a reference client | every instruction, with the PDAs, as `Ix` builders; the CLI below. |
| `pqtlsn` (the `pqtlsn-cli` crate) | as a tool | the prover, the notary and seat daemons, receipts, `verify`. |
| receipts (`pqtlsn-receipt/2`) | yes, through `pqtlsn verify` or `pqtlsn_mpc::receipt` | the format names its version; a verifier refuses one it does not know. |

### How you will know a layout changed

- Every program account opens with an 8-byte magic whose last character is its layout version (`PQSLREQ7`,
  `PQSLSTS5`, and the example consumer's `PQSLCON4`). The wire crate compares all eight bytes, so an old reader
  refuses a new account instead of misreading it. Check the magic in your own code the same way (or use the
  crate's readers, which do).
- The statement carries its version in its tag (`sol-pqtlsn/C/v6`), and each hash has a versioned domain.
- Instruction data has no version byte. An instruction whose meaning changes gets a new tag, and a retired tag
  is never reused (`ix.rs` lists the retired ones).
- `docs/LAYOUTS.md` changes in the same commit as the layout. Watching that file is enough.

What is moving right now (see DESIGN.md): the response upload (`Commit` with a buffer, `Write`, `Seal`, `Open`,
`CloseBuffer`) is replacing the Merkle-proved `Stream`; `share_root` leaves the statement; `CloseRequest`
becomes permissionless. What is decided and stable in shape: the two modes, the fee and outcome table, the
statement's role, the release message, Jorts Everyday80 seat keys, at most four seats per set.

## A local run, from an empty machine

This runs a real session against a live API (api.kraken.com's public time endpoint, which serves TLS 1.3 with
`X25519MLKEM768` and `TLS_CHACHA20_POLY1305_SHA256`) with two seats in their own processes, on a local
validator, in mode A (the requester is its own prover). A 2-of-2 set reads the chain at `confirmed` from one
endpoint; a set with `t < n` needs two endpoints on distinct hosts (DESIGN.md §5).

Needs: Rust (`rustup`), `curl`, `openssl`, about 8 GB of free memory (the prover peaks near 3 GB, each seat less),
and network access to api.kraken.com.

```sh
# 1. Toolchains. The repository builds with the pinned nightly; Agave 4.0.2 brings solana-test-validator and
#    cargo-build-sbf. (Agave 4.5 or later adds 4,096-byte v1 transactions; 4.0.2 uses legacy ones.)
rustup toolchain install nightly-2026-06-21
git clone https://github.com/emberian/pqtlsn && cd pqtlsn && rustup override set nightly-2026-06-21
R=$PWD
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) T=aarch64-apple-darwin ;; Darwin-x86_64) T=x86_64-apple-darwin ;; *) T=x86_64-unknown-linux-gnu ;;
esac
curl -sSfL "https://github.com/anza-xyz/agave/releases/download/v4.0.2/solana-release-$T.tar.bz2" | tar -xj -C "$HOME"
export PATH="$HOME/solana-release/bin:$PATH"

# 2. Build: the prover and seats, the client, the program.
cargo build --release -p pqtlsn-cli
(cd sol && cargo build --release -p pqtlsn-sol-client)
(cd sol/program && cargo-build-sbf --arch v3 -- --ignore-rust-version)
P=$R/target/release/pqtlsn; S=$R/sol/target/release/pqtlsn-sol

# 3. A validator with a DREGG-shaped mint and a funded token account for the payer.
W=$(mktemp -d) && cd "$W"
solana-keygen new --no-bip39-passphrase -so payer.json; solana-keygen new --no-bip39-passphrase -so program.json
PAYER=$(solana-keygen pubkey payer.json); PROG=$(solana-keygen pubkey program.json)
$S local-accounts --out accounts --owner "$PAYER" > accounts.flags
TOK=$(awk '/token.json/{print $2}' accounts.flags)
nohup solana-test-validator --ledger ledger --reset --quiet --rpc-port 18899 --faucet-port 19900 \
  --bpf-program "$PROG" "$R/sol/target/deploy/pqtlsn_sol_program.so" $(cat accounts.flags) \
  > validator.log 2>&1 & echo $! > validator.pid
sleep 10
RPC=http://127.0.0.1:18899; C=(--rpc $RPC --program $PROG --keypair payer.json)
solana -u $RPC airdrop 100 "$PAYER"

# 4. Two seats: each has an ML-DSA-87 link key, a Jorts Everyday80 release key, and a Solana owner key.
for k in 0 1; do
  mkdir -p seat$k/rel && openssl rand -hex 32 > seat$k/mldsa.seed && openssl rand -hex 32 > seat$k/jorts.seed
  solana-keygen new --no-bip39-passphrase -so seat$k/owner.json
  solana -u $RPC airdrop 10 "$(solana-keygen pubkey seat$k/owner.json)"
done
printf '{"threshold": 2, "seats": [{"address": "127.0.0.1:47910", "key": "%s"}, {"address": "127.0.0.1:47911", "key": "%s"}]}\n' \
  "$($P notary-key --seed-file seat0/mldsa.seed)" "$($P notary-key --seed-file seat1/mldsa.seed)" > roster.json
SEATS=$(for k in 0 1; do printf '%s:%s,' "$(solana-keygen pubkey seat$k/owner.json)" "$($P notary-key --seed-file seat$k/jorts.seed --jorts)"; done)
$S create-seat-set "${C[@]}" --threshold 2 --seats "${SEATS%,}" | tee set.log
SET=$(awk '/^seat set /{print $3}' set.log)
for k in 0 1; do cat > seat$k/daemon.json <<EOF
{ "listen": "127.0.0.1:4791$k",
  "identity": { "seed_file": "$W/seat$k/mldsa.seed", "jorts_seed_file": "$W/seat$k/jorts.seed" },
  "engines": ["authenticated"], "servers": ["api.kraken.com"], "roots": "mozilla",
  "roster_file": "$W/roster.json", "max_sessions": 2, "memory_budget_mb": 4000,
  "chain": { "rpc": ["127.0.0.1:18899"], "commitment": "confirmed", "program": "$PROG",
             "owner": "$(solana-keygen pubkey seat$k/owner.json)", "release_dir": "$W/seat$k/rel",
             "release_cmd": "$S release --rpc $RPC --program $PROG --keypair $W/seat$k/owner.json --request \"\$PQTLSN_SOL_REQUEST\" --file \"\$PQTLSN_SOL_RELEASE\" >> $W/seat$k/release.log 2>&1" },
  "log": "$W/seat$k/daemon.log" }
EOF
  nohup $P notary-daemon --config seat$k/daemon.json > seat$k/stdout.log 2>&1 & echo $! > seat$k/daemon.pid
done

# 5. The request: the server's key as of now, the template digest of the exact GET, the value to extract.
URL=https://api.kraken.com/0/public/Time
SPKI=$($P probe api.kraken.com:443 | grep -o '"server_key_spki_sha256": *"[0-9a-f]*"' | head -1 | grep -o '[0-9a-f]\{64\}')
TPL=$($P template --url $URL | grep -o '"template_digest": *"[0-9a-f]*"' | grep -o '[0-9a-f]\{64\}')
$S create-request "${C[@]}" --token $TOK --seat-set $SET --name api.kraken.com --spki $SPKI --url $URL \
  --pointer /result/unixtime --type number --self --template $TPL | tee create.log
REQ=$(awk '/^request /{print $2}' create.log)

# 6. The session. The prover commits through the command given; each seat posts its own release.
mkdir sess
$P notarize-quorum -t 2 -n 2 --roster roster.json --group hybrid --suite chacha20 --url $URL \
  --sol-request $REQ --sol-rpc 127.0.0.1:18899 --sol-confirmed --sol-program $PROG --sol-session $W/sess \
  --sol-commit-cmd "$S commit --rpc $RPC --program $PROG --keypair $W/payer.json --request $REQ --session \"\$PQTLSN_SOL_SESSION\"" \
  --out receipt.pqtlsn

# 7. Open the response on-chain, read the answer, settle, close.
$S open "${C[@]}" --request $REQ --session sess --wait-s 60
$S show --rpc $RPC --request $REQ        # FULFILLED, value "<unix time>"
$S settle "${C[@]}" --request $REQ --prover-token $TOK --requester-token $TOK
$S close-request "${C[@]}" --request $REQ --token $TOK
$P verify receipt.pqtlsn                 # the same session as an off-chain receipt

# 8. Stop what you started, by PID file.
for f in seat0/daemon.pid seat1/daemon.pid validator.pid; do kill "$(cat $f)"; done
```

Every `pqtlsn-sol` command prints the compute units, bytes and wall time of each transaction it lands. For a
look at the program without the network or the MPC, `pqtlsn-sol demo "${C[@]}" --token $TOK` runs the whole on-chain
flow with a canned session (three seats, one released after the answer and paid like the others).

The shell above works in bash and zsh; `C` is an array so that `"${C[@]}"` passes the common flags.

The recipe follows the end-to-end runs of 2026-12-09 (three seats there, with two HTTPS endpoints through
tunnels). While the upload replaces the stream, `commit` and `open` change underneath, and the buffer's rent comes
back with its own close before `close-request`.

## The four ideas

### Signed receipts from the CLI, no chain

**Exists.** This is pqtlsn's original mode and the most exercised path. A prover and a notary (or `t` of up to
four seats) run the TLS client jointly; the result is a receipt signed with ML-DSA-87 that a third party checks:
this server sent this response to this request.

```sh
pqtlsn notarize-2pc --url https://api.kraken.com/0/public/Time --disclose-response --out r.pqtlsn   # notary in-process
pqtlsn verify r.pqtlsn                    # prints what it attests and the notary key digests to pin
pqtlsn notary-serve --listen 0.0.0.0:47900               # a notary in its own process (or notary-daemon --config)
pqtlsn notarize-2pc --url ... --notary host:47900 --header "x-api-key: $KEY" --redact-header x-api-key
```

A redacted header is never seen by the notary. Without `--disclose-response` the receipt attests ciphertext and
the prover decides later whether to reveal the secret. **Missing:** a library API documented for embedding (use
`pqtlsn_mpc::notarize` and `pqtlsn_mpc::receipt` from the source), a public notary to point at, and a stability
promise for the receipt format beyond its version tag. **First step:** notarize the endpoint you care about with
an in-process notary and check `pqtlsn verify` reports what your verifier needs (engine, server, request digest,
time); then move the notary to another machine.

### An escrow that releases when an API returns a value

**Exists.** `sol/consumer` is meant to be copied: its `Init` pins the sol-pqtlsn program, the server (name and key),
the template's bytes, the query, the seat set, a minimum threshold, a maximum age and the fee terms; `Ask` creates a
pool request by CPI; `Use` reads the answer straight from the request account (owner, address, state, server,
template, query, seat set, threshold, requester, type, freshness by the server's `Date`, and an answer no newer than
the last one used is refused). An escrow replaces `Use` with "check the answer, then move the funds".
**Missing:** the consumer asks in pool mode, so someone must run a prover for it, and there is no prover service
that watches for requests and claims them (a prover today is `pqtlsn-sol claim` followed by `pqtlsn
notarize-quorum --sol-request`). `pqtlsn template --url URL --out FILE` writes the encoded template that
`consumer-init --template-file` and a pool `create-request --template-file` take, and prints its digest. **First step:** copy `sol/consumer`, change `Use` into your release
condition, and test it in LiteSVM the way `sol/client/tests/e2e.rs` tests the consumer, with a canned session from
`sol/client/src/canned.rs`; no MPC is needed until the live run. Decide what your escrow does on NO_ANSWER and on
expiry: the request returns every amount, and your program should too.

### Payouts on public data

**Exists:** mode B. A request offers a prover fee and asks for a bond; any prover may claim it; the prover fee is
paid when the server's answer is opened (FULFILLED or UNANSWERED), the bond always comes back, and a lapsed claim
reopens the request. The template is on-chain, so a prover knows what to fetch. **Missing:** prover automation
(watching for OPEN requests, deciding which to take, claiming, running the session, uploading), a named-prover
option (decided), a measured picture of what a prover spends per request against what it is offered, and anything
beyond one request per question: recurring feeds, aggregation over several servers or several provers. **First
step:** run one pool request by hand end to end (the recipe above with `--template-file` instead of `--self`,
`claim` before the session, and a 2-of-2 or 3-seat set) and record each party's transactions and SOL; that is
the cost model a payout scheme has to beat.

### An explorer for requests, seats and fees

**Exists:** all state is in program accounts with fixed layouts. Find them with `getProgramAccounts` filtered by
the magic at offset 0 (`PQSLREQ7` requests, `PQSLSTS5` seat sets), decode with the wire crate's offsets (or a port
of [`LAYOUTS.md`](LAYOUTS.md)), and read the result with `account::answer`. Seat registration, rotation and expiry
are logged as `pqtlsn/seat` events, expiries with silent seats as `pqtlsn/silent`. Per seat: `EARNED`, the leaf
bitmap (how many releases a key has left), expiry. Per request: state, fees, bond, who released, who was wrong or
silent, the value and its time. **Missing:** request state changes are not logged as events, so history means
reading transactions; closed accounts vanish, so an explorer must index before `CloseRequest`; nothing maps a
seat's Jorts key to its operator. **First step:** a read-only page over a local validator running `pqtlsn-sol
demo` in a loop, decoding requests and seat sets with `pqtlsn-sol-wire` compiled to wasm (it is `no_std` and has no
dependencies).

## Reporting a bug

Open an issue at https://github.com/emberian/pqtlsn/issues with the commit, the command or test, and what you
saw. For something that would let a party forge an answer or move someone else's funds, say so in the title. A
failing test is the most useful report; the tests in `sol/client/tests/e2e.rs` show how to build one against the
program in LiteSVM.
