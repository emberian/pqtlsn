# Building on sol-pqtlsn

sol-pqtlsn is a separate project built on pqtlsn, the notary, and shares its repository for convenience; the
notary has nothing to do with Solana. To build the notary alone, see the README's "Build".

You can build on this now. The design is in [`DESIGN.md`](DESIGN.md), with what is built, what is in flight and
what is decided marked as such. Code generated this fast has bugs; when you find one, report it (last section).
Everything below runs against a local validator; the same programs are on devnet for a demo (last section before
"The four ideas", and [`sol/DEVNET.md`](../sol/DEVNET.md)). Nothing is on mainnet.

## What to depend on, and how

| Piece | Depend on it | How |
|---|---|---|
| `crates/pqtlsn-sol-wire` | yes: it is the single source of every account layout, the statement, the release message and every instruction encoder | `no_std`, no dependencies, no allocation. Read accounts through its offset constants, `account::answer` (query 0's value and the request's policy) and `account::result` (each query's result, in a FULFILLED request only; a usable negative of an UNANSWERED one is `account::negative`); build instruction data with `ix::CreateRequest::encode`, `ix::commit`, `ix::release` and the rest. Never copy an offset or a tag into your own code by hand: the layouts change, and the crate changes with them. |
| [`LAYOUTS.md`](LAYOUTS.md) | as a reference and a change log | generated from the wire crate by `cargo run -q -p pqtlsn-sol-wire --example layouts`; CI fails if it is stale, so every layout change is a diff of that file. |
| `sol/consumer` | as a template to copy | an example consumer program: pins a server, a template, a query and a seat, asks by CPI, reads the answer with no CPI. |
| `sol/client` (`pqtlsn-sol`) | as a tool and a reference client | every instruction, with the PDAs, as `Ix` builders; the CLI below. |
| `pqtlsn` (the `pqtlsn-cli` crate) | as a tool | the prover, the notary and seat daemons, receipts, `verify`, `pqtlsn prove` (a requester's whole run in one command), `pqtlsn bridge` (the page drives it), `pqtlsn prover-daemon` (a pool prover); operators read [`RUNNING_A_PROVER.md`](RUNNING_A_PROVER.md) and [`RUNNING_A_SEAT.md`](RUNNING_A_SEAT.md). |
| receipts (`pqtlsn-receipt/2`) | yes, through `pqtlsn verify` or `pqtlsn_mpc::receipt` | the format names its version; a verifier refuses one it does not know. |

### How you will know a layout changed

- Every program account opens with an 8-byte magic whose last character is its layout version (`PQSLREQC`
  requests, `PQSLSEA2` seats, and the example consumer's `PQSLCON6`). The wire crate compares all eight bytes, so an old reader
  refuses a new account instead of misreading it. Check the magic in your own code the same way (or use the
  crate's readers, which do).
- The statement carries its version in its tag (`sol-pqtlsn/C/v6`), and each hash has a versioned domain.
- Instruction data has no version byte. An instruction whose meaning changes gets a new tag, and a retired tag
  is never reused (`ix.rs` lists the retired ones).
- `docs/LAYOUTS.md` changes in the same commit as the layout. Watching that file is enough.

The response upload (`Commit`, `Write`, `Seal`, `Open`, `CloseBuffer`) has replaced the Merkle-proved `Stream`
(tag 11, retired), and `CloseRequest` is open to anyone after `CLOSE_GRACE`. Still moving (see DESIGN.md):
`share_root` leaves the statement. What is decided and stable in shape: the two modes, the fee and outcome table,
the statement's role, the release message, Jorts Everyday80 seat keys, one seat per request.

## A local run, from an empty machine

This runs a real session against a live API (api.kraken.com's public time endpoint, which serves TLS 1.3 with
`X25519MLKEM768` and `TLS_CHACHA20_POLY1305_SHA256`) with one seat in its own process, on a local validator,
in mode A (the requester is its own prover). The seat reads the local validator at `confirmed`.

Needs: Rust (`rustup`), `curl`, `openssl`, a few GB of free memory (measured peaks: 1.39 GB for prover and notary together in one process under the authenticated engine (README, "Live servers"), 0.56 to 0.66 GB for the prover alone under the asymmetric engine ("Tails", below)),
and network access to api.kraken.com (and api.npmjs.org for the fact, step 8).

```sh
# 1. Toolchains. The repository builds with the pinned nightly. Agave 4.0.2 brings cargo-build-sbf; Agave 4.5
#    brings the solana-test-validator, solana and spl-token that take 4,096-byte v1 transactions. 4.5.0 has no
#    release binaries yet (2026-12-10); 4.5.0-rc.1 has them for macOS arm64 and Linux x86_64 (on an Intel Mac,
#    drop it: 4.0.2's validator runs everything below in legacy transactions).
rustup toolchain install nightly-2026-06-21
git clone https://github.com/emberian/pqtlsn && cd pqtlsn && rustup override set nightly-2026-06-21
R=$PWD
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) T=aarch64-apple-darwin ;; Darwin-x86_64) T=x86_64-apple-darwin ;; *) T=x86_64-unknown-linux-gnu ;;
esac
for v in 4.0.2 4.5.0-rc.1; do mkdir -p "$HOME/agave-$v" && curl -sSfL "https://github.com/anza-xyz/agave/releases/download/v$v/solana-release-$T.tar.bz2" | tar -xj -C "$HOME/agave-$v"; done
export PATH="$HOME/agave-4.5.0-rc.1/solana-release/bin:$HOME/agave-4.0.2/solana-release/bin:$PATH"

# 2. Build: the prover and seats, the client, the program.
cargo build --release -p pqtlsn-cli
(cd sol && cargo build --release -p pqtlsn-sol-client --bins --example fact_consumer)
(cd sol/program && cargo-build-sbf --arch v3 -- --ignore-rust-version)
P=$R/target/release/pqtlsn; S=$R/sol/target/release/pqtlsn-sol; FC=$R/sol/target/release/examples/fact_consumer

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

# 4. The seat: an ML-DSA-87 link key, a Jorts Everyday80 release key, and a Solana owner key that creates
#    its seat account and is paid its fees (here the payer, whose DREGG account settlement pays into).
mkdir -p seat/rel && openssl rand -hex 32 > seat/mldsa.seed && openssl rand -hex 32 > seat/jorts.seed
#    The seat account names the link key: the prover below runs only with a far end that holds it.
$S create-seat "${C[@]}" --pk "$($P notary-key --seed-file seat/jorts.seed --jorts)" \
  --link-key "$($P notary-key --seed-file seat/mldsa.seed 2>/dev/null)" | tee seat.log
SEAT=$(awk '/^seat /{print $2}' seat.log)
cat > seat/daemon.json <<EOF
{ "listen": "127.0.0.1:47910",
  "identity": { "seed_file": "$W/seat/mldsa.seed", "jorts_seed_file": "$W/seat/jorts.seed" },
  "engines": ["authenticated", "asymmetric"], "servers": ["api.kraken.com", "api.npmjs.org"], "roots": "mozilla",
  "max_sessions": 2, "memory_budget_mb": 4000,
  "chain": { "rpc": ["127.0.0.1:18899"], "commitment": "confirmed", "program": "$PROG",
             "owner": "$PAYER", "min_seat_fee": 0, "release_dir": "$W/seat/rel",
             "release_cmd": "$S release --rpc $RPC --program $PROG --keypair $W/payer.json --request \"\$PQTLSN_SOL_REQUEST\" --file \"\$PQTLSN_SOL_RELEASE\" >> $W/seat/release.log 2>&1" },
  "log": "$W/seat/daemon.log" }
EOF
nohup $P notary-daemon --config seat/daemon.json > seat/stdout.log 2>&1 & echo $! > seat/daemon.pid

# 5. The request: the server's key as of now, the template digest of the exact GET, the value to extract.
URL=https://api.kraken.com/0/public/Time
SPKI=$($P probe api.kraken.com:443 | grep -o '"server_key_spki_sha256": *"[0-9a-f]*"' | head -1 | grep -o '[0-9a-f]\{64\}')
TPL=$($P template --url $URL | grep -o '"template_digest": *"[0-9a-f]*"' | grep -o '[0-9a-f]\{64\}')
$S create-request "${C[@]}" --token $TOK --seat $SEAT --name api.kraken.com --spki $SPKI --url $URL \
  --pointer /result/unixtime --type number --self --template $TPL | tee create.log
REQ=$(awk '/^request /{print $2}' create.log)

# 6. The session, two-party with the seat. The prover commits, uploads and seals through the command
#    given; the seat posts its own release.
mkdir sess
$P notarize-2pc --notary 127.0.0.1:47910 --group hybrid --suite chacha20 --url $URL \
  --sol-request $REQ --sol-rpc 127.0.0.1:18899 --sol-confirmed --sol-program $PROG --sol-session $W/sess \
  --sol-keypair $W/payer.json --sol-commit-cmd "$S commit --rpc $RPC --program $PROG --keypair $W/payer.json --request $REQ --session \"\$PQTLSN_SOL_SESSION\"" \
  --out receipt.pqtlsn

# 7. Open the response on-chain, read the answer, settle, close.
$S open "${C[@]}" --request $REQ --session sess --wait-s 60
$S show --rpc $RPC --program $PROG --request $REQ   # FULFILLED, value "<unix time>"
$S settle "${C[@]}" --request $REQ --prover-token $TOK --requester-token $TOK --seat-token $TOK
$S close-buffer "${C[@]}" --request $REQ   # the buffer's rent to the prover; close-request waits for it
$S close-request "${C[@]}" --request $REQ --token $TOK
$P verify receipt.pqtlsn                 # the same session as an off-chain receipt

# 8. A fact instead of the response: "api.npmjs.org counted at least 1,000,000 downloads of left-pad last week",
#    about the package named beside the count. The chain gets the fact and the package's name, never the
#    response; the seat sees every response byte but the count. `pqtlsn prove` creates the request, runs the
#    session with the seat (asymmetric engine), commits the records with no pad and posts the fact; the seat
#    checks the proof and the post, and its own FactRelease concludes the request.
NPM=https://api.npmjs.org/downloads/point/last-week/left-pad
NSPKI=$($P probe api.npmjs.org:443 | grep -o '"server_key_spki_sha256": *"[0-9a-f]*"' | head -1 | grep -o '[0-9a-f]\{64\}')
$P prove --rpc 127.0.0.1:18899 --confirmed --program $PROG --keypair payer.json --sol-client $S \
  --seat $SEAT --seat-tcp 127.0.0.1:47910 --engine asymmetric --token $TOK --spki $NSPKI --url $NPM \
  --pointer /downloads --fact at-least:1000000 --subject-pointer /package --no-settle --work fact > fact.json
FREQ=$(grep -o '"request": *"[1-9A-HJ-NP-Za-km-z]*"' fact.json | grep -o '[1-9A-HJ-NP-Za-km-z]\{32,44\}')
$S fact --rpc $RPC --program $PROG --request $FREQ   # FULFILLED; FACT value >= 1000000: true, ..., subject "left-pad"
# A consumer takes the fact only once it has pinned every term itself: the program, the server's name and key,
# the template, both queries, the predicate, the seat, the requester it serves, that party's subject, a recent Date.
$FC --rpc $RPC --program $PROG --request $FREQ --name api.npmjs.org --spki $NSPKI \
  --template "$($P template --url $NPM | grep -o '"template_digest": *"[0-9a-f]*"' | grep -o '[0-9a-f]\{64\}')" \
  --fact at-least:1000000 --pointer /downloads --subject-pointer /package \
  --seat $SEAT --requester $PAYER --subject left-pad     # TAKEN: left-pad at-least:1000000 is true
$S settle "${C[@]}" --request $FREQ --prover-token $TOK --requester-token $TOK --seat-token $TOK
$S close-buffer "${C[@]}" --request $FREQ
$S close-request "${C[@]}" --request $FREQ --token $TOK

# 9. Stop what you started, by PID file.
for f in seat/daemon.pid validator.pid; do kill "$(cat $f)"; done
```

A request that carries a credential (a bearer token as a private part of the template) runs the same way;
[`sol/demo/credentialed`](../sol/demo/credentialed/README.md) runs one against a local API that refuses it
without the token, then checks the token is in no transaction, account, ledger file, seat file or seat memory.

Every `pqtlsn-sol` command prints the compute units, bytes and wall time of each transaction it lands. For a
look at the program without the network or the MPC, `pqtlsn-sol demo "${C[@]}" --token $TOK` runs the whole on-chain
flow with a canned session.

The shell above works in bash and zsh; `C` is an array so that `"${C[@]}"` passes the common flags.

`pqtlsn-sol commit` posts `Commit`, the `Write`s and `Seal` (the pad goes on-chain at `Seal`), reading `pad.bin`
from the session directory. With `--range OFFSET:LEN` (and `--content-type`) instead of `--pointer`, a request
asks for body bytes instead of a JSON value. For a POST, give `pqtlsn template` the same `--data` (and
`--redact-body`) as the session; `notarize-2pc --proved-tail` or `--prover-tail` sends the body after a client
`KeyUpdate` (the seat's daemon must allow it: `"limits": {"proved_tail": true, "prover_tail": true}`, engine
`asymmetric`), and the request must be created with the same `--shape`.

### Measured on 2026-12-10, commit 81ccd9e

On an Apple-silicon Mac against a local `solana-test-validator` 4.5.0-rc.1 (v1 transactions active), the program
built by `cargo-build-sbf` 4.0.0. The recipe above was extracted from this file and run under bash as written,
except that the toolchain, the clone and the Agave download were the machine's existing copies: exit 0, 74 s
including an incremental build, FULFILLED, settled and closed, the receipt valid, everything stopped by its PID
file. The on-chain crates (`sol/`, `pqtlsn-sol-wire`, `pqtlsn-sol-extract`, `pqtlsn-tls`) were byte-identical to
81ccd9e; the prover and seat binary was built from the same tree, which also carried unlanded work in
`pqtlsn-mpc` and `pqtlsn-cli` (the key schedule among it), so the session's AND counts are that tree's. Every
transaction landed in 0.40 to 0.44 s at `confirmed` (`claim` at `finalized`, same). Lamports are the local
validator's rent (6,960 a byte with the 128-byte overhead), not mainnet's.

**A pool request with a named prover** (api.kraken.com `/0/public/Time`, `/result/unixtime`; requester, prover
and seat owner three separate keys; the seat a `notary-daemon` in its own process, authenticated engine):

| step | who signs | CU | bytes | tx |
|---|---|---|---|---|
| create_request (`--prover`, template file) | requester | 19,989 | 957 | v1 |
| claim | prover | 594 | 244 | legacy |
| session (2-party, X25519MLKEM768, ChaCha20) | prover + seat | 4.86 s wall, 635,006 AND triples, 0.30 MB online | | |
| commit / write / seal | prover | 12,364 / 510 / 2,159 | 958 / 1,867 / 341 | legacy / v1 / legacy |
| release (masked secret + Jorts Everyday80 signature) | seat | 70,250 | 1,150 | v1 |
| open (whole response, one transaction) | prover | 180,994 | 281 | legacy |
| settle | anyone | 9,727 | 474 | legacy |
| close_buffer / close_request | anyone / requester | 948 / 4,715 | 277 / 377 | legacy |

| party | fronted | returned | net |
|---|---|---|---|
| requester | 2,300 DREGG escrowed (2,000 prover fee, 300 seat fee); request rent 18,388,320 lamports | the rent at `close_request` | −2,300 DREGG, −10,000 lamports (2 fees) |
| prover | buffer rent 12,340,080 lamports at `commit` | the rent at `close_buffer`; 2,000 DREGG at `settle` | +2,000 DREGG, −35,000 lamports (7 fees) |
| seat owner | seat account 2,902,320 lamports (until `close-seat`) | 300 DREGG at `settle` | +300 DREGG, −5,000 lamports per release |

The self request of the recipe is the same without `claim` (create_request 18,306 CU, 840 B, v1; settle 6,034 CU).

**Tails.** pq.cloudflareresearch.com (answers a POST with HTML), a 10,240-byte body, one redacted header line,
asymmetric engine, `--range 0:64 --content-type text/html`, self request:

| | session wall | prover peak RSS | online | commit | write | open |
|---|---|---|---|---|---|---|
| proved tail (`--shape proved-tail`) | 5.38 s | 660 MB | 18.2 MB, 92 rounds | 43,814 CU | 4,096 + 3,265 B, v1 | 585,994 CU, 1 tx |
| prover-held tail (`--shape prover-tail`) | 4.16 s | 559 MB | 18.5 MB, 90 rounds | 43,814 CU | 4,096 + 3,265 B, v1 | 585,996 CU, 1 tx |

Both FULFILLED with the page's first 64 bytes; the receipts verify and name the split.

**Failure paths**, each driven and settled (pool requests with a named prover unless marked self):

| case | how | outcome | DREGG |
|---|---|---|---|
| nobody seals, self | create, wait out the deadline | EXPIRED, code 1 | the 300 escrowed (a self request has no prover fee) back |
| a pool claim seals nothing | claim with a 20-slot window, wait | `settle` reopens it (OPEN, 2,740 CU); a second claim lapses; after the deadline EXPIRED, code 1 | 2,300 back |
| a seal after the deadline | session slower than a 60-slot deadline | `seal` refused (custom 2, DEADLINE); EXPIRED, code 1 | 2,300 back, buffer rent back |
| the seat never releases | the daemon's release command posts nothing | the seat signs no receipt either; EXPIRED, code 2 (seat silent) | 2,300 back |
| the value is absent | `--pointer /result/nothere`, self | UNANSWERED, code 0x30, after `open` | 300 to the seat |
| RELEASED, nobody opens | release lands, no `open` | `settle` refused (TOO_EARLY) until `OPEN_GRACE` (216,000 slots) passed; then settled RELEASED: seat paid, prover fee back | 300 to the seat, 2,000 back |

The last case needs about a day of slots. The validator was stopped, the ledger snapshotted at its finalized slot
(`agave-ledger-tool -l ledger create-snapshot <slot> ledger`) and restarted without `--reset` with
`--warp-slot <slot + 217,000>`; a warp without the snapshot restarts from genesis and loses every account.

**A fact** (step 8; api.npmjs.org `/downloads/point/last-week/left-pad`, `{"downloads":1766340,...,"package":"left-pad"}`
in three response records of about 1.75 kB; X25519MLKEM768, ChaCha20, asymmetric engine; self requests; the seat
a `notary-daemon` in its own process):

| step | who signs | CU | bytes | tx |
|---|---|---|---|---|
| create_request (two queries: the count and the subject) | requester | 18,439 to 21,439 | 1,055 | v1 |
| session (2-party) | prover + seat | 3.95 to 4.19 s wall, prover peak 751 MB; the release phase (commit, upload, seal, reveal, fact proof, post, the seat's release) 2.67 to 2.94 s, 138.5 kB to the seat | | |
| commit / write / seal (no pad) | prover | 13,213 / 510 / 2,008 | 958 / 2,007 / 341 | legacy / v1 / legacy |
| post_fact (output, subject, Date) | prover | 1,270 | 263 | legacy |
| fact_release (Jorts Everyday80 over the posted fact) | seat | 63,533 | 1,118 | v1 |
| settle / close_buffer / close_request | anyone / anyone / requester | 6,037 / 948 / 4,718 | 410 / 277 / 377 | legacy |

Nothing is opened on-chain; the request concludes FULFILLED at the seat's release, its value one byte (the
output), the subject as result row 1, the response's `Date` as the answer's date.

| case | how | outcome |
|---|---|---|
| a true fact with a subject | step 8 | FULFILLED, true, subject "left-pad"; the consumer example takes it |
| a false fact, no subject | `--fact at-least:100000000`, no `--subject-pointer` | FULFILLED, false; `pqtlsn-sol fact` prints it as about the holder of the credential in the template, not bound to the requester |
| a post naming another subject | `pqtlsn prove --hold-fact`, then `pqtlsn-sol post-fact --output 1 --subject right-pad --date <the fact's>` | the post lands; the seat refuses ("the posted fact is not the one the seat checked"), spends no Jorts leaf and signs no receipt; after the deadline EXPIRED, code 2 (seat silent): every fee back to the requester |
| the field is not of the predicate's class | `--pointer /start --type string --fact at-least:1` (a date string under a decimal comparison) | the prover refuses before attesting anything; nothing posted; after the deadline EXPIRED, code 4 (fact unposted) |
| a consumer pinning another term | the consumer example with another subject, constant, requester, seat, server key, query or program, or `--max-age-s 1` | refused by the check for that term |

## On devnet

**A demo, with nothing stable.** The program ids below are redeployed and recycled whenever the code moves; read
[`sol/DEVNET.md`](../sol/DEVNET.md) for the ids in force, the commit they were built from, every run made there
with its transactions, and how devnet differs from the local validator. Do not pin an id, and keep nothing there.

As of 2026-12-11, built from `c93de48` (`sol/DEVNET.md` has the hashes and the escrow, lockfile attestation and
feeds programs deployed beside these):

| | address |
|---|---|
| sol-pqtlsn | `6XuB9BsdVnwpGC8d8RdfE9yJ5n3ersiJExCHZDhQd55u` |
| example consumer | `3NENL8B1EwVevvpdJGESUwJYZEfZytBRSSVK2XEcxFjD` |
| registry sentry | `6hQPZnJFR1kEtsKP57nxz5eFpiqvJ19TA1JNANKz4rit` |
| DREGG (devnet test) mint, Token-2022 | `BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB` |
| builders' wallet of these builds | `4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP` |
| a demo seat you may use | `DKvRkbZz5sXGv9ofkndQGs6NyywznuBZnATbmzesA7NT` at `2.31.77.40:47910` (TCP) |

The demo seat is a `notary-daemon` on one of our build machines. **There is no promise of uptime**: it may be
stopped, moved or replaced by another seat at any time (each seat layout change gives it a new address), and it
serves only `api.kraken.com`, `api.npmjs.org`, `crates.io`, `pq.cloudflareresearch.com` and `api.osv.dev`, at most
two sessions at once, for a seat fee of 0. Whatever it sees is what any seat sees (DESIGN.md); the response of a
request you make becomes public on-chain.

A self request against it, as a stranger to this project would make it (measured on 2026-12-11 from a fresh clone of
`main` at `161f293`, built as in step 2, with a fresh key holding 0.05 SOL and no DREGG: FULFILLED, settled and closed,
74 s, three transactions of its own and 15,000 lamports in fees, plus 0.00077 SOL once for its token account):

```sh
# Binaries built from main (step 2 above, which defines $P and $S). --cluster devnet fills the RPC endpoint and the
# program id and checks the endpoint's genesis hash; pqtlsn prove sends its transactions through $S.
export SOL_PQTLSN_DREGG_MINT=BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB      # without these two the client
export SOL_PQTLSN_BUILDER=4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP          # uses mainnet's and is refused
solana-keygen new --no-bip39-passphrase -o me.json; ME=$(solana-keygen pubkey me.json)
# Devnet SOL from https://faucet.solana.com (api.devnet.solana.com answers requestAirdrop with HTTP 410).
spl-token -ud --program-2022 --fee-payer me.json create-account BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB --owner $ME
TOK=$(spl-token -ud --program-2022 address --token BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB --owner $ME --verbose | awk '/Associated token address/{print $NF}')
$P prove --cluster devnet --keypair me.json --sol-client $S --url https://api.kraken.com/0/public/Time \
  --pointer /result/unixtime --type number --seat DKvRkbZz5sXGv9ofkndQGs6NyywznuBZnATbmzesA7NT \
  --seat-tcp 2.31.77.40:47910 --token $TOK --seat-fee 0 --response-is-public
```

With `--seat-fee 0` the escrow is 0 and an empty token account is enough; the test mint has no mint authority, so
test DREGG comes only from someone who holds it. To run your own seat or prover on devnet instead, follow
[`RUNNING_A_SEAT.md`](RUNNING_A_SEAT.md) and [`RUNNING_A_PROVER.md`](RUNNING_A_PROVER.md) with the RPC and the two
variables above; `sol/DEVNET.md` lists the configurations of the seats and the prover that ran there.

## The four ideas

### Signed receipts from the CLI, no chain

**Exists.** This is pqtlsn itself, the notary, which needs no chain and nothing of sol-pqtlsn; it is the most
exercised path. A prover and a notary (or `t` of up to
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
the template's bytes, the query, the seat, a maximum age and the fee terms; `Ask` creates a
pool request by CPI; `Use` reads the answer straight from the request account (owner, address, state, server,
template, query, policy (joint, fully disclosed), seat, requester, type, freshness by the server's `Date`, and an answer no newer than
the last one used is refused). An escrow replaces `Use` with "check the answer, then move the funds".
**Missing:** the consumer asks in pool mode, so someone must run a prover for it: `pqtlsn
prover-daemon` watches for open pool requests, claims what its configuration serves and answers it
([`RUNNING_A_PROVER.md`](RUNNING_A_PROVER.md)); by hand a prover is `pqtlsn-sol claim` followed by `pqtlsn prove
--request`. `pqtlsn template --url URL --out FILE` writes the encoded template that
`consumer-init --template-file` and a pool `create-request --template-file` take, and prints its digest. **First step:** copy `sol/consumer`, change `Use` into your release
condition, and test it in LiteSVM the way `sol/client/tests/e2e.rs` tests the consumer, with a canned session from
`sol/client/src/canned.rs`; no MPC is needed until the live run. Decide what your escrow does on NO_ANSWER and on
expiry: the request returns every amount, and your program should too.

### Payouts on public data

**Exists:** mode B. A request offers a prover fee; any prover may claim it (a claim posts nothing), or only the
prover it names (`create-request --prover ADDR`); the prover fee is paid when the server's answer is opened
(FULFILLED or UNANSWERED), and a lapsed claim reopens the request. A pool request is joint. The template is on-chain,
so a prover knows what to fetch. Only a dated status 200 whose value is absent, `null` or of another type is a
usable negative (`account::negative`). Prover automation is `pqtlsn prover-daemon` (watching for OPEN requests,
deciding which to take, claiming, running the session, uploading, settling). **Missing:** a measured picture of what a prover spends per request against what it is offered, and aggregation
over several provers. Recurring readings of one question, combined across seats, are the feeds layer (`sol/feeds`,
[`FEEDS.md`](FEEDS.md)), refreshed by `pqtlsn-sol feeds keep`. **First
step:** run one pool request by hand end to end (the recipe above with `--template-file` instead of `--self`,
`claim` before the session) and record each party's transactions and SOL; that is
the cost model a payout scheme has to beat.

### An explorer for requests, seats and fees

**Exists:** a read-only explorer page, `explorer/` ([`EXPLORER.md`](EXPLORER.md)), published beside the seat page. All
state is in program accounts with fixed layouts. Find them with `getProgramAccounts` filtered by
the magic at offset 0 (`PQSLREQC` requests, `PQSLSEA2` seats), decode with the wire crate's offsets (or a port
of [`LAYOUTS.md`](LAYOUTS.md)), and read the result with `account::answer`. Seat registration, rotation and expiry
are logged as `pqtlsn/seat` events, expiries with silent seats as `pqtlsn/silent`. Per seat: its owner, its open
requests, the leaf bitmap (how many releases a key has left), expiry. Per request: state, fees, the named prover, the
outcome code, the value and its time. **Missing:** request state changes are not logged as events, so history means
reading transactions; closed accounts vanish, so an explorer must index before `CloseRequest`; nothing maps a
seat's Jorts key to its operator.

## Reporting a bug

Open an issue at https://github.com/emberian/pqtlsn/issues with the commit, the command or test, and what you
saw. For something that would let a party forge an answer or move someone else's funds, say so in the title. A
failing test is the most useful report; the tests in `sol/client/tests/e2e.rs` show how to build one against the
program in LiteSVM.
