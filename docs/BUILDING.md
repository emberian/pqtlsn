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
| receipts (`pqtlsn-receipt/6`, bytes in `pqtlsn_wire::receipt`) | yes, through `pqtlsn verify` or `pqtlsn_mpc::receipt` | the format names its version; a verifier refuses one it does not know. |

### How you will know a layout changed

- Every program account opens with an 8-byte magic whose last character is its layout version
  ([`LAYOUTS.md`](LAYOUTS.md), generated from the wire crate, lists the request's, the seat's and the others'; the
  example consumer's is `pqtlsn_sol_consumer::layout::MAGIC`). The wire crate compares all eight bytes, so an old reader
  refuses a new account instead of misreading it. Check the magic in your own code the same way (or use the
  crate's readers, which do).
- The notary's statement carries its tag and version (`pqtlsn/statement`, version 1) and its kind, and each hash has
  a versioned domain.
- Instruction data has no version byte. An instruction whose meaning changes gets a new tag, and a retired tag
  is never reused (`ix.rs` lists the retired ones).
- `docs/LAYOUTS.md` changes in the same commit as the layout. Watching that file is enough.

Still moving (see DESIGN.md): `share_root` leaves the statement. What is decided and stable in shape: the two
modes, the fee and outcome table, the statement's role, the seat's endorsement and release token, Jorts Everyday80
seat keys, one serving seat per request.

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
pqtlsn-sol verify <RECEIPT> --request <REQUEST> --body -   # the receipt ask kept: pinned to the seat key its request recorded, then the chain's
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
`request` group (`pqtlsn-sol request --help`): create, open, settle, close. The query is `--pointer` and
`--type`, shaped by `--content-type`, `--max-body` and `--no-require-date`; a POST takes `--data`; a private
header is `--header "Authorization: Bearer …" --redact-header Authorization` (a hole in the template on-chain, never
seen by the seat).

## On devnet

**A demo, with nothing stable.** The program ids below are redeployed and recycled whenever the code moves; read
[`sol/DEVNET.md`](../sol/DEVNET.md) for the ids in force, the commit they were built from, every run made there
with its transactions, and how devnet differs from the local validator. Do not pin an id, and keep nothing there.

As of 2026-12-13, built from `4b7a520` (`sol/DEVNET.md` has the hashes and the escrow, lockfile attestation and
feeds programs deployed beside these):

| | address |
|---|---|
| sol-pqtlsn | `FHrPFENUxLeYf6a1DSuqmaQ5p3LVcfb4seokk3JHYXXb` |
| example consumer | `F2CWb17RGdiMa4DTZxk7LbbNwBh9Zjhza6fMWzXcCsib` |
| registry sentry | `9Lr7roZLtrFMox8ryiiAb8Zm9VQdgejm9E76hBgGQq1P` |
| DREGG (devnet test) mint, Token-2022 | `3UMgqvvbR6HXDk5fB8heTz9KEYr8vYosNgbNtZHUesca` |
| builders' wallet of these builds | `4zrxtw5c4oPLpuTQbLYjRCXFUudvFCNNjzR9LqVQvEwP` |
| a demo seat you may use | `H5NAcYMNaEGNAsjjM5TMKVfrkZwreSu4tcSnuDf6bE5o` at `35.208.78.86:47910` (TCP, GCP Intel TDX attested seat) |

The demo seat is an attested `pqtlsn-sol` seat VM running in GCP Intel TDX (`sol/DEVNET.md`). **There is no promise of uptime**: it may be
stopped, moved or replaced by another seat at any time (each seat layout change or VM reboot gives it a new address). It
serves any host, at most four sessions at once, for the stock seat fee (67 test DREGG; under the response check 108
declaring ChaCha20-Poly1305 or 86 declaring AES-128-GCM,
more for longer templates, more requests or larger response limits: `ask` prints the sum before it signs). Whatever
it sees is what any seat sees (DESIGN.md); the response of a request you make becomes public on-chain.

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
account = "H5NAcYMNaEGNAsjjM5TMKVfrkZwreSu4tcSnuDf6bE5o"
tcp = "35.208.78.86:47910"
END
pqtlsn-sol ask https://api.kraken.com/0/public/Time --pointer /result/unixtime --type number --seat demo
```

The seat fee is escrowed from your DREGG account when the request is created and paid to the seat's owner at
settlement (with the builders' 5% beside it). To obtain test DREGG on devnet, send `0.001 SOL` to the devnet drip
(`FZ48JBFSQAnvpnmsinS2AHbDd8VjEZT4rDrpMsqVzexG`, which holds the test mint's mint authority and mints 1,000 test DREGG
once per wallet; the demo web pages offer a button for this). To run your own seat or prover on devnet instead, follow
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
pqtlsn verify r.pqtlsn --unpinned --body -   # what it claims, and the notary key digests: an in-process key is nobody's to pin
pqtlsn notary serve --ephemeral --listen 0.0.0.0:47900   # a notary in its own process (or `notary serve --config`)
pqtlsn notarize <URL> --notary host:47900 --header "x-api-key: $KEY" --redact-header x-api-key
```

A redacted header is never seen by the notary. Without `--disclose` the receipt attests ciphertext and
the prover decides later whether to reveal the secret. **Missing:** a library API documented for embedding (use
`pqtlsn_mpc::notarize` and `pqtlsn_mpc::receipt` from the source), a public notary to point at, and a stability
promise for the receipt format beyond its version tag. **First step:** notarize the endpoint you care about with
an in-process notary and check `pqtlsn verify --unpinned` reports what your verifier needs (engine, server, request
digest, time); then move the notary to another machine and verify with its pin (`pqtlsn verify --pin`).

### An escrow that releases when an API returns a value

**Exists.** `sol/consumer` is meant to be copied: its `Init` pins the sol-pqtlsn program, the server (name and key),
the template's bytes, the query, the seat, a maximum age and the fee terms; `Ask` creates a
pool request by CPI; `Use` reads the answer straight from the request account (owner, address, state, server,
template, query, policy (joint), seat, requester, type, freshness by the server's `Date`, and an answer no newer than
the last one used is refused), finding the request's address with one `create_program_address` by the bump the
request stores; its admin sends `Use`, the settlement, the response buffer's close and the request's `Close` in one
transaction (`pqtlsn-sol consumer use`), and `CloseConsumer` returns the consumer's and its policy's rent (2,276 B
together) when it is retired (`pqtlsn-sol consumer close-consumer`). An escrow replaces `Use` with "check the answer,
then move the funds".
**Missing:** the consumer asks in pool mode, so someone must run a prover for it: `pqtlsn-sol
prover run` watches for open pool requests, answers what its configuration serves and commits it
([`RUNNING_A_PROVER.md`](RUNNING_A_PROVER.md)); `prover run --rounds 1` answers one round by hand. `pqtlsn template <URL> -o FILE` writes the encoded template that
`pqtlsn-sol consumer init` and a pool `pqtlsn-sol request create` take, and prints its digest. **First step:** copy `sol/consumer`, change `Use` into your release
condition, and test it in LiteSVM the way `sol/client/tests/e2e.rs` tests the consumer, with a canned session from
`sol/client/src/canned.rs`; no MPC is needed until the live run. Decide what your escrow does on NO_ANSWER and on
expiry: the request returns every amount, and your program should too.

### Payouts on public data

**Exists:** mode B. A request offers a prover fee; any prover may commit it (the first whole commitment wins), or
only the up to four provers it lists, the first at once and the others once the first's window has passed
(`pqtlsn-sol request create --prover NAME|ADDR`, repeated; `DESIGN.md` §2, "Who may commit it"); the prover fee is paid when the server's
answer is opened (FULFILLED or UNANSWERED). A pool request is joint. The template is on-chain,
so a prover knows what to fetch. Only a dated status 200 whose value is absent, `null` or of another type is a
usable negative (`account::negative`). Prover automation is `pqtlsn-sol prover run` (watching for OPEN requests,
deciding which to take, running the session, uploading and committing, settling). **Missing:** a measured picture of what a prover spends per request against what it is offered, and aggregation
over several provers. Recurring readings of one question, combined across seats, are the feeds layer (`sol/feeds`,
[`FEEDS.md`](FEEDS.md)), refreshed by `pqtlsn-sol feeds keep`. **First
step:** run one pool request end to end (`pqtlsn-sol request create --pool --prover-fee N`, then
`pqtlsn-sol prover run --rounds 1` with the prover's key, `--keypair`) and record each party's transactions and SOL; that is
the cost model a payout scheme has to beat.

### An explorer for requests, seats and fees

**Exists:** a read-only explorer page, `explorer/` ([`EXPLORER.md`](EXPLORER.md)), published beside the seat page. All
state is in program accounts with fixed layouts. Find them with `getProgramAccounts` filtered by
the magic at offset 0 (`account::request::MAGIC`, `account::seat::MAGIC`; their bytes in [`LAYOUTS.md`](LAYOUTS.md)), decode with the wire crate's offsets (or a port
of [`LAYOUTS.md`](LAYOUTS.md)), and read the result with `account::answer`. Seat registration, rotation and expiry
are logged as `pqtlsn/seat` events, expiries unreleased by their serving seat as `pqtlsn/unreleased`. Per seat: its owner, its open
requests, the leaf bitmap (which leaves of its key a `Commit` took), expiry. Per request: state, fees, the listed provers and their window, the
outcome code, the value and its time. **Missing:** request state changes are not logged as events, so history means
reading transactions; closed accounts vanish, so an explorer must index before `CloseRequest`; nothing maps a
seat's Jorts key to its operator.

## Reporting a bug

Open an issue at https://github.com/emberian/pqtlsn/issues with the commit, the command or test, and what you
saw. For something that would let a party forge an answer or move someone else's funds, say so in the title. A
failing test is the most useful report; the tests in `sol/client/tests/e2e.rs` show how to build one against the
program in LiteSVM.
