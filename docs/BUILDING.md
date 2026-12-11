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
| `sol/wire` | yes: it is the single source of every account layout, the statement, the release message and every instruction encoder | `no_std`, no dependencies, no allocation. Read accounts through its offset constants, `account::answer` (query 0's value and the request's policy) and `account::result` (each query's result, in a FULFILLED request only; a usable negative of an UNANSWERED one is `account::negative`); build instruction data with `ix::CreateRequest::encode`, `ix::commit`, `ix::release` and the rest. Never copy an offset or a tag into your own code by hand: the layouts change, and the crate changes with them. |
| [`LAYOUTS.md`](LAYOUTS.md) | as a reference and a change log | generated from the wire crate by `cargo run -q -p pqtlsn-sol-wire --example layouts`; CI fails if it is stale, so every layout change is a diff of that file. |
| `sol/consumer` | as a template to copy | an example consumer program: pins a server, a template, a query and a seat, asks by CPI, reads the answer with no CPI. |
| `sol/client` (`pqtlsn-sol`) | as a tool and a reference client | every instruction, with the PDAs, as `Ix` builders; the one CLI of sol-pqtlsn: `ask` (a requester's whole run in one command), `request` (its single steps), `seat` (create, run, attest), `prover run` (a pool prover) and `prover bridge` (the page drives it), and the applications' groups; operators read [`RUNNING_A_PROVER.md`](RUNNING_A_PROVER.md) and [`RUNNING_A_SEAT.md`](RUNNING_A_SEAT.md). |
| `pqtlsn` (the `pqtlsn-cli` crate) | as a tool | the notary alone: `notarize`, `verify`, `probe`, `template`, `notary serve\|signer\|key`, `relay`. It knows nothing of Solana. |
| receipts (`pqtlsn-receipt/3`) | yes, through `pqtlsn verify` or `pqtlsn_mpc::receipt` | the format names its version; a verifier refuses one it does not know. |

### How you will know a layout changed

- Every program account opens with an 8-byte magic whose last character is its layout version (`PQSLREQD`
  requests, `PQSLSEA2` seats, and the example consumer's `PQSLCON7`). The wire crate compares all eight bytes, so an old reader
  refuses a new account instead of misreading it. Check the magic in your own code the same way (or use the
  crate's readers, which do).
- The notary's statement carries its tag and version (`pqtlsn/statement`, version 1) and its kind, and each hash has
  a versioned domain.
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
in mode A (the requester is its own prover).

Needs: Rust (`rustup`), `curl`, a few GB of free memory (measured peaks: 1.39 GB for prover and notary together in one process under the authenticated engine (README, "Live servers"), 0.56 to 0.66 GB for the prover alone under the asymmetric engine ("Tails", below)),
and network access to api.kraken.com.

```sh
# 1. Toolchains. The repository builds with the pinned nightly. Agave 4.0.2 brings cargo-build-sbf; Agave 4.5
#    brings the solana-test-validator that takes 4,096-byte v1 transactions. 4.5.0 has no release binaries yet
#    (2026-12-10); 4.5.0-rc.1 has them for macOS arm64 and Linux x86_64 (on an Intel Mac, drop it: 4.0.2's
#    validator runs everything below in legacy transactions, except the watchtower's requests).
rustup toolchain install nightly-2026-06-21
git clone https://github.com/emberian/pqtlsn && cd pqtlsn && rustup override set nightly-2026-06-21
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) T=aarch64-apple-darwin ;; Darwin-x86_64) T=x86_64-apple-darwin ;; *) T=x86_64-unknown-linux-gnu ;;
esac
for v in 4.0.2 4.5.0-rc.1; do mkdir -p "$HOME/agave-$v" && curl -sSfL "https://github.com/anza-xyz/agave/releases/download/v$v/solana-release-$T.tar.bz2" | tar -xj -C "$HOME/agave-$v"; done
export PATH="$HOME/agave-4.5.0-rc.1/solana-release/bin:$HOME/agave-4.0.2/solana-release/bin:$PATH"

# 2. Build: the notary's `pqtlsn`, sol-pqtlsn's `pqtlsn-sol`, and the programs (into sol/target/deploy, where
#    `local up` finds them).
cargo build --release -p pqtlsn-cli
(cd sol && cargo build --release -p pqtlsn-sol-client --bin pqtlsn-sol)
for d in program escrow feeds/program lockfile sentry consumer; do (cd sol/$d && cargo-build-sbf --arch v3 -- --ignore-rust-version); done
export PATH="$PWD/target/release:$PWD/sol/target/release:$PATH"

# 3. A validator with every program deployed, a payer with 100 SOL and 1,000,000 DREGG, a seat serving, and
#    the profile "local" naming them all. PQTLSN_SOL_HOME keeps this run's profile and keys out of
#    ~/.config/pqtlsn-sol.
export PQTLSN_SOL_HOME=$(mktemp -d)
pqtlsn-sol local up

# 4. Ask: create the request naming the seat, run the session with it as your own prover, commit, open,
#    settle and close. It asks before it starts, because the whole response becomes public on-chain.
pqtlsn-sol ask https://api.kraken.com/0/public/Time --pointer /result/unixtime --type number --keep
pqtlsn-sol show <REQUEST>                     # the request ask printed: FULFILLED, settled, the answer and its date
pqtlsn-sol verify <RECEIPT> --request <REQUEST> --body -   # the receipt ask kept: the notary's checks, then the chain's
pqtlsn-sol request close <REQUEST>            # --keep settled but kept the account for the two commands above

# 5. Stop what `local up` started (by its PID files).
pqtlsn-sol local down
```

A request that carries a credential (a bearer token as a private part of the template) runs the same way;
[`sol/demo/credentialed`](../sol/demo/credentialed/README.md) runs one against a local API that refuses it
without the token, then checks the token is in no transaction, account, ledger file, seat file or seat memory.

Every `pqtlsn-sol` command takes `--json` (one object on stdout, nothing else there; a keeper, which may run
until stopped — `prover run`, `prover bridge`, `feeds keep`, `sentry keep`, `lockfile keep|watch` — writes JSON
lines instead: one object a row as it happens (the bridge: one line at start, its link and token), then a keeper's
closing object) and exits non-zero on any failure. `local up` writes the profile; `pqtlsn-sol --help` and `pqtlsn-sol <group> --help` are the manual.

`ask` is the whole of a self request. Its single steps, for a script or for what it does not cover, are the
`request` group (`pqtlsn-sol request --help`): create, claim, open, settle, close. The query is `--pointer` and
`--type`, shaped by `--content-type`, `--max-body` and `--no-require-date`; a POST takes `--data`; a private
header is `--header "Authorization: Bearer …" --redact-header Authorization` (a hole in the template on-chain, never
seen by the seat).

### Measured on 2026-12-10, commit 81ccd9e

On an Apple-silicon Mac against a local `solana-test-validator` 4.5.0-rc.1 (v1 transactions active), the program
built by `cargo-build-sbf` 4.0.0. The recipe as this file had it then (the same transactions, driven by the
commands that came before `pqtlsn-sol`'s groups) was extracted and run under bash as written, except that the toolchain, the clone and the Agave download were the machine's existing copies: exit 0, 74 s
including an incremental build, FULFILLED, settled and closed, the receipt valid, everything stopped by its PID
file. The on-chain crates (`sol/`, `pqtlsn-sol-wire`, `pqtlsn-sol-extract`, `pqtlsn-tls`) were byte-identical to
81ccd9e; the prover and seat binary was built from the same tree, which also carried unlanded work in
`pqtlsn-mpc` and `pqtlsn-cli` (the key schedule among it), so the session's AND counts are that tree's. Every
transaction landed in 0.40 to 0.44 s at `confirmed` (`claim` at `finalized`, same). Lamports are the local
validator's rent (6,960 a byte with the 128-byte overhead), not mainnet's.

**A pool request with a named prover** (api.kraken.com `/0/public/Time`, `/result/unixtime`; requester, prover
and seat owner three separate keys; the seat a daemon in its own process, authenticated engine):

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
| prover-held tail (`--shape prover-tail`) | 4.16 s | 559 MB | 18.5 MB, 90 rounds | 43,814 CU | 4,096 + 3,265 B, v1 | 585,996 CU, 1 tx |

FULFILLED with the page's first 64 bytes; the receipt verifies and names the split.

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

## On devnet

**A demo, with nothing stable.** The program ids below are redeployed and recycled whenever the code moves; read
[`sol/DEVNET.md`](../sol/DEVNET.md) for the ids in force, the commit they were built from, every run made there
with its transactions, and how devnet differs from the local validator. Do not pin an id, and keep nothing there.

As of 2026-12-11, built from `9846e74` (`sol/DEVNET.md` has the hashes and the escrow, lockfile attestation and
feeds programs deployed beside these):

| | address |
|---|---|
| sol-pqtlsn | `GV2fcXGfYYjG7nfPVyQz5EHHRdMXstRqwWJTjTEkZjA3` |
| example consumer | `374e1gCyAinvbpPhpMGrumoSJvbbnxEDQjnoxK3ph7hp` |
| registry sentry | `8czGNUzYQ53r2rsqxH7sAMrnjktgZwbLPrKPXvLAyV2s` |
| DREGG (devnet test) mint, Token-2022 | `BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB` |
| builders' wallet of these builds | `4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP` |
| a demo seat you may use | `HvosLijbBrwdefgDkuRjt6cMLjzRKEEyNHBaSG1tzbaX` at `2.31.77.40:47910` (TCP) |

The demo seat is a `pqtlsn-sol seat run` on one of our build machines. **There is no promise of uptime**: it may be
stopped, moved or replaced by another seat at any time (each seat layout change gives it a new address), and it
serves only `api.kraken.com`, `api.npmjs.org`, `crates.io`, `pq.cloudflareresearch.com` and `api.osv.dev`, at most
two sessions at once, for a seat fee of 0. Whatever it sees is what any seat sees (DESIGN.md); the response of a
request you make becomes public on-chain.

A self request against it, as a stranger to this project would make it:

```sh
# Binaries built from main (step 2 above). `init --cluster devnet` writes the profile "devnet": the endpoint,
# its genesis hash (checked), the programs and the devnet test mint of the build, your keypair (made if the
# file is absent), and its DREGG token account.
export PQTLSN_SOL_HOME=$(mktemp -d)
pqtlsn-sol init --cluster devnet --keypair me.json
# Devnet SOL from https://faucet.solana.com (api.devnet.solana.com answers requestAirdrop with HTTP 410).
# The demo seat goes into the profile: its account and where it listens.
cat >> "$PQTLSN_SOL_HOME/profiles.toml" <<'END'
[devnet.seats.demo]
account = "HvosLijbBrwdefgDkuRjt6cMLjzRKEEyNHBaSG1tzbaX"
tcp = "2.31.77.40:47910"
END
pqtlsn-sol ask https://api.kraken.com/0/public/Time --pointer /result/unixtime --type number --seat demo --seat-fee 0
```

A seat fee of 0 escrows nothing and an empty token account is enough; the test mint has no mint authority, so
test DREGG comes only from someone who holds it. To run your own seat or prover on devnet instead, follow
[`RUNNING_A_SEAT.md`](RUNNING_A_SEAT.md) and [`RUNNING_A_PROVER.md`](RUNNING_A_PROVER.md) with the profile
`init --cluster devnet` wrote; `sol/DEVNET.md` lists the configurations of the seats and the prover that ran there.

## The four ideas

### Signed receipts from the CLI, no chain

**Exists.** This is pqtlsn itself, the notary, which needs no chain and nothing of sol-pqtlsn; it is the most
exercised path. A prover and a notary (or `t` of up to
four seats) run the TLS client jointly; the result is a receipt signed with ML-DSA-87 that a third party checks:
this server sent this response to this request.

```sh
pqtlsn notarize https://api.kraken.com/0/public/Time --disclose -o r.pqtlsn   # notary in this process (a demonstration)
pqtlsn verify r.pqtlsn --body -              # prints what it attests and the notary key digests to pin
pqtlsn notary serve --ephemeral --listen 0.0.0.0:47900   # a notary in its own process (or `notary serve --config`)
pqtlsn notarize <URL> --notary host:47900 --header "x-api-key: $KEY" --redact-header x-api-key
```

A redacted header is never seen by the notary. Without `--disclose` the receipt attests ciphertext and
the prover decides later whether to reveal the secret. **Missing:** a library API documented for embedding (use
`pqtlsn_mpc::notarize` and `pqtlsn_mpc::receipt` from the source), a public notary to point at, and a stability
promise for the receipt format beyond its version tag. **First step:** notarize the endpoint you care about with
an in-process notary and check `pqtlsn verify` reports what your verifier needs (engine, server, request digest,
time); then move the notary to another machine.

### An escrow that releases when an API returns a value

**Exists.** `sol/consumer` is meant to be copied: its `Init` pins the sol-pqtlsn program, the server (name and key),
the template's bytes, the query, the seat, a maximum age and the fee terms; `Ask` creates a
pool request by CPI; `Use` reads the answer straight from the request account (owner, address, state, server,
template, query, policy (joint), seat, requester, type, freshness by the server's `Date`, and an answer no newer than
the last one used is refused). An escrow replaces `Use` with "check the answer, then move the funds".
**Missing:** the consumer asks in pool mode, so someone must run a prover for it: `pqtlsn-sol
prover run` watches for open pool requests, claims what its configuration serves and answers it
([`RUNNING_A_PROVER.md`](RUNNING_A_PROVER.md)); `prover run --rounds 1` answers one round by hand. `pqtlsn template <URL> -o FILE` writes the encoded template that
`pqtlsn-sol consumer init` and a pool `pqtlsn-sol request create` take, and prints its digest. **First step:** copy `sol/consumer`, change `Use` into your release
condition, and test it in LiteSVM the way `sol/client/tests/e2e.rs` tests the consumer, with a canned session from
`sol/client/src/canned.rs`; no MPC is needed until the live run. Decide what your escrow does on NO_ANSWER and on
expiry: the request returns every amount, and your program should too.

### Payouts on public data

**Exists:** mode B. A request offers a prover fee; any prover may claim it (a claim posts nothing), or only the
prover it names (`pqtlsn-sol request create --prover NAME|ADDR`); the prover fee is paid when the server's answer is opened
(FULFILLED or UNANSWERED), and a lapsed claim reopens the request. A pool request is joint. The template is on-chain,
so a prover knows what to fetch. Only a dated status 200 whose value is absent, `null` or of another type is a
usable negative (`account::negative`). Prover automation is `pqtlsn-sol prover run` (watching for OPEN requests,
deciding which to take, claiming, running the session, uploading, settling). **Missing:** a measured picture of what a prover spends per request against what it is offered, and aggregation
over several provers. Recurring readings of one question, combined across seats, are the feeds layer (`sol/feeds`,
[`FEEDS.md`](FEEDS.md)), refreshed by `pqtlsn-sol feeds keep`. **First
step:** run one pool request end to end (`pqtlsn-sol request create --pool --prover-fee N`, then
`pqtlsn-sol prover run --rounds 1` with the prover's key, `--keypair`) and record each party's transactions and SOL; that is
the cost model a payout scheme has to beat.

### An explorer for requests, seats and fees

**Exists:** a read-only explorer page, `explorer/` ([`EXPLORER.md`](EXPLORER.md)), published beside the seat page. All
state is in program accounts with fixed layouts. Find them with `getProgramAccounts` filtered by
the magic at offset 0 (`PQSLREQD` requests, `PQSLSEA2` seats), decode with the wire crate's offsets (or a port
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
