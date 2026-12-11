# Deploying sol-pqtlsn

sol-pqtlsn is a separate project built on pqtlsn, the notary, and shares its repository for convenience; the
notary has nothing to do with Solana and no part in anything below.

**Status (2026-12-11): on devnet (every program built from `c93de48`, upgradeable; `DEVNET.md`); not on mainnet;
under independent review; do not deploy this commit to mainnet.** The reviews' findings
(F1 to F8, G1 to G3, and the third review's H1, M1 to M3, L1 to L7) have fixes in this commit that the
reviewers have not yet re-read. A session on-chain has one seat: the seat sets (and with them H3, a wrong
share among `t`) were cut (`docs/DESIGN.md` §12). A release whose
masked secret, xor the pad posted at `Seal`, does not open the statement's secret commitment lands nothing,
and the request expires with the seat silent.

Open design questions the code does not settle: a chain-ordered request is one record, at most 16 KB; who
holds the program's upgrade authority. The program is deployed upgradeable (devnet today):
whoever holds that authority can change it. A funded request pays the builders' amounts and account it stored, so
a new rate or builders' wallet applies only to requests funded after an upgrade (review F3), and every build settles
and closes the requests of the layouts before it ("Upgrading in place" below, review F2).

Deployment to devnet or mainnet is ember's decision. Everything below has been run end to end against a
local `solana-test-validator` (Agave 4.0.2), and the build, the test mint and the deploy against devnet on
2026-12-10 ([`DEVNET.md`](DEVNET.md): the ids, the runs, and what devnet does differently, among it the
10,240-byte minimum `ExtendProgram` an upgrade of a growing program meets there).

## Build

```sh
cd sol/program
cargo-build-sbf --arch v3 -- --ignore-rust-version          # mainnet DREGG mint and builders' wallet pinned
SOL_PQTLSN_DREGG_MINT=<devnet test mint> SOL_PQTLSN_BUILDER=<deployer pubkey> \
    cargo-build-sbf --arch v3 -- --ignore-rust-version      # devnet
# The escrow reads one sol-pqtlsn deployment, fixed at build (an SBF build without it fails), with the
# same mint as the base program:
cd ../escrow && PQTLSN_ESCROW_BASE_PROGRAM=<the base program id> cargo-build-sbf --arch v3 -- --ignore-rust-version
```

### The builders' fee destination

The program pays the builders' fee (5% of each fee paid at settlement, `request::BUILDER_BPS`; `docs/DESIGN.md` §4) to the
associated Token-2022 account, for the pinned mint, of one wallet fixed at build time, as the mint is:
- mainnet default: `J2pW9PQdkJTy2PTzdFUnYFHgbT8btCaY7ZqYHpMFJF5G` (ember's; a destination address only);
- `SOL_PQTLSN_BUILDER=<wallet>` at build time sets another. Devnet and local builds set the deployer's, so tests can
  observe the fee. A fork sets its own wallet: the fee is whoever builds and deploys the program's, and nothing in the
  program or on-chain names anyone else.

Clients must use the same wallet: `pqtlsn_sol_client` (so `pqtlsn-sol`, `pqtlsn prove` and the daemons, which run it,
and the LiteSVM tests) reads `SOL_PQTLSN_BUILDER` at run time (default mainnet's), as it reads `SOL_PQTLSN_DREGG_MINT`. A client built for another wallet passes another
account, and the program refuses it (`Custom(29)`). The rate is a constant of the program and there is no
configuration account or instruction that changes the rate or the wallet. A request stores the amounts it was funded
with and the builders' wallet it escrowed them for (`request::BUILDER_WALLET`, layout v12), and `Settle` pays that
wallet's associated account and no other: a build with another wallet pays only the requests funded after it.
`pqtlsn-sol settle` passes that account (`pqtlsn_sol_client::builder_token_of`). Requests of the layouts before v12
store no wallet and pay the running build's, as they always did.

`CreateRequest` refuses to fund a request until the account exists. `pqtlsn-sol create-request` creates it if missing
(the associated token program's `CreateIdempotent`, the requester's payer paying its rent once for the cluster:
170 bytes, 767,350 lamports at mainnet's 2026-12-09 rent); `pqtlsn-sol local-accounts` writes it for a local
validator. If the builders close it, or change it so it would refuse a plain transfer (a required memo, any extension
but `ImmutableOwner`), settlements return their share to the requester until it is made again: it can never hold a
settlement up, and keeping it open is the builders' business.

Toolchain used for every figure here: `cargo-build-sbf 4.0.0`, platform-tools v1.53 (rustc 1.89.0),
SBPF v3. The mainnet build of `c93de48` (step 1 of "Mainnet" below, verbatim, on the Mac, 2026-12-11) is
405,928 B, SHA-256 `bcd6228a…`; the devnet build of the same commit (test mint, the deployer as builders' wallet)
is the same size, and that is what devnet runs (`DEVNET.md`). Every figure below is computed from that size. The
program needs no heap
(`no_allocator`), and the build reports no stack frame over 4 KB.

Checked on 2026-12-09 with `solana feature status` on devnet and mainnet-beta (not assumed):
- active on both: SBPFv3 deployment (SIMD-0178/0189/0377), the secp256r1 precompile, the
  curve25519, alt_bn128 and Poseidon syscalls, and `enable_tx_v1` (4,096-byte v1 transactions; read
  2026-12-10);
- inactive on both: `big_mod_exp`, `remaining_compute_units`, and the CPI nesting raise to 8;
- `sol_sha256` and `sol_keccak256` are baseline and have no feature gate.

The program uses only `sol_sha256`, `sol_keccak256`, the clock, rent and Instructions sysvars (the last to read
the secp256r1 precompile's instructions in an attested seat's registration and in collateral posts), and CPIs to
System and Token-2022, which are nested at most 3 deep through the example consumer.

## The DREGG mint off mainnet

The program pins one mint at build time. The mainnet DREGG mint
(`XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump`) does not exist on devnet, and nobody here holds its
key. On devnet, create a Token-2022 test mint of the same shape and build against it:

```sh
spl-token --url devnet --program-2022 create-token --decimals 6 --enable-metadata   # prints MINT
spl-token --url devnet initialize-metadata MINT "DREGG (devnet test)" DREGG ""
spl-token --url devnet create-account MINT && spl-token --url devnet mint MINT 1000000
spl-token --url devnet authorize MINT mint --disable
spl-token --url devnet authorize MINT metadata-pointer --disable   # optional
```

These take the CLI's default keypair as payer and authority; with none configured, pass `--fee-payer`,
`--mint-authority` and, to `mint`, the recipient token account. Stop at the first error: `authorize ...
--disable` cannot be undone, and a mint whose `mint` step failed is useless once it has run (a first devnet
mint was lost that way).

Leave no freeze authority (the default above sets none), so the mint has the same shape as mainnet's:
6 decimals, no mint or freeze authority, metadata-pointer and token-metadata extensions only. Run the
client with the same `SOL_PQTLSN_DREGG_MINT` in its environment.


### Attested seats: the test root

`--features attest-test-root` builds a program that pins the test PKI's root (`pqtlsn_attest::TEST_ROOT_KEY`) in place
of Intel's. Its private key is in this repository, so a seat it accepts **proves the plumbing, not a TEE**. Such a
build is held apart two ways, each checked by the compiler or the program, not by this page:

- it serves attested-seat instructions at one program id only, `pqtlsn_sol_wire::cluster::TEST_ROOT_PROGRAM`
  (`2R28yRKkPJYvzmhcDJ9QNURxy2Z4RMsMEpuZ4fRku7pL`, the base58 of `SHA-256("pqtlsn/test-root-program/v1")`). Nobody
  holds a private key for that address and a program is first deployed with its own account's signature, so the build
  can be deployed on no cluster: LiteSVM loads it, and a local validator does with
  `solana-test-validator --bpf-program 2R28yRKkPJYvzmhcDJ9QNURxy2Z4RMsMEpuZ4fRku7pL <file.so>`. Under any other id
  (a production one) it refuses every attested-seat instruction (`Custom(30)`). A build that names another id in
  `PQTLSN_TEST_ROOT_PROGRAM` (how the id used to be chosen) does not compile;
- it must pin a test mint (`SOL_PQTLSN_DREGG_MINT`): a build with mainnet's mint, or with no mint named, and the test
  root does not compile.

Every attestation record holds the SHA-256 of the root that verified it (`attestation::ROOT`), and a consumer passes
the root it accepts to `pqtlsn_sol_wire::attest::attested_answer` (`INTEL_ROOT` for real TDX), so a test-root record
is never read as Intel's, whichever program wrote it.

```sh
env -u PQTLSN_TEST_ROOT_PROGRAM SOL_PQTLSN_DREGG_MINT=<test mint> \
  cargo-build-sbf --manifest-path program/Cargo.toml --sbf-out-dir /tmp/attest-test --features attest-test-root -- --ignore-rust-version
```

The LiteSVM tests load it from `SOL_PQTLSN_ATTEST_SO` (default `target/deploy/pqtlsn_sol_program_attest_test.so`) at
that id. Before deploying a production build, check
that the `.so` holds Intel's root and not the test one:

```sh
python3 -c "import sys; d=open(sys.argv[1],'rb').read(); \
  i=bytes.fromhex('0ba9c4c0c0c86193a3fe23d6b02cda10a8bbd4e88e48b4458561a36e705525f5'); \
  t=bytes.fromhex('0217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed'); \
  assert i in d and t not in d, 'wrong root'; print('Intel root')" target/deploy/pqtlsn_sol_program.so
```

## Deploy

```sh
solana-keygen new -o ~/keys/sol-pqtlsn-program.json      # keep outside the repository
solana program deploy --url devnet --program-id ~/keys/sol-pqtlsn-program.json \
    sol/target/deploy/pqtlsn_sol_program.so
```

Rent (mainnet's figures, with the whole table, are under "Mainnet" below; devnet charges the same 2,575 lamports
a byte; a local `solana-test-validator` charges 5,080):
- program data (the `.so` plus 45 bytes): refundable on close;
- a request account (the head and opening state, about 2.2 KB for one query) and its 165-byte escrow:
  refunded to whoever paid them (`CreateRequest`'s payer, recorded in the request) by `CloseRequest`
  after settlement, which the requester may post at once (`pqtlsn-sol close-request`; the example
  consumer's `Close`) and anyone after `CLOSE_GRACE` (216,000 slots);
- a seat (369 B; 1,279,775 lamports on mainnet, at the same 2,575 lamports a byte): refunded to its owner by `CloseSeat`, less a 40-byte tombstone's
  rent (432,600 lamports; magic and owner, `seat::CLOSED_LEN`) kept at the seat's address
  for good, so that the address never names another seat; seat fees are paid at settlement straight to a
  token account of the owner, so a seat holds no vault;
- a request's template bytes add their rent to the request's. The program stores up to 4,096 (`MAX_TEMPLATE`),
  which a program creating the request by CPI can pass; a client sending `CreateRequest` itself is bound by the
  one v1 transaction that carries it: 3,269 bytes with a one-byte server name and URL and one query, less with
  more of either (`pqtlsn-sol create-request` computes the room for its request and says so before signing,
  `pqtlsn_sol_client::template_room`; review M2);
- a response buffer (the response's records plus 32 bytes; 16,897 B, 0.0438 SOL on mainnet, for a 16.5 kB response):
  fronted by the prover at `Commit`, returned to it by `CloseBuffer` (anyone, after settlement).

Then each seat's owner, from its own key:
- `CreateSeat` with the seat's Jorts Everyday80 public key, its expiry and the hash of its ML-DSA-87 link key
  (`pqtlsn-sol create-seat --pk ... --link-key ...`; a seat holds no stake). A prover runs a session only with
  the link key the seat account names. The owner signs: nobody can make a seat in someone else's name.

There is nothing else to configure: no admin, no configuration account and no server registry. Each
request names its server (name and key; the program computes the pin), its fees as absolute amounts,
and its template, so the program could be deployed `--final`; it is not: it is upgradeable by its author,
on devnet and on mainnet (ember's decision; "Mainnet" below says what that means for a user).

## Upgrading in place

The program is upgradeable, on devnet and on mainnet (ember's decision), and an upgrade must never strand what an
earlier build funded. Each build keeps this:

- **Requests.** The request head is append-only (`account::request::Layout`): a new layout only adds fields after the
  old head, and the tail (queries, opening state, result rows, template bytes) follows the head as before. Each build
  lists the earlier layouts it can still meet on a cluster in `request::RETIRED`: today v11 `PQSLREQB` (head 1,008),
  v10 `PQSLREQA` (1,000) and v9 `PQSLREQ9` (984), all three deployed on devnet (`DEVNET.md`). `Settle`,
  `CloseBuffer` and `CloseRequest` take them, each field a layout lacks at its default: `PROVER_PAY` pay-on-answer
  (v9, v10), the builders' shares 0 (v9 escrowed none), `BUILDER_WALLET` the running build's (v9 to v11). Every other
  instruction takes only the current layout, so nothing an old request waits for can come, and it settles at once:
  - open, claimed or committed: `EXPIRED` with `EXPIRED_RETIRED_LAYOUT` (5), every unit back to the requester, no seat
    logged silent;
  - released and not yet opened: as a released request settled unopened, the seat's fee to its owner and the prover's
    back to the requester;
  - concluded (fulfilled, unanswered, no answer): by its outcome, as its own build pays.

  Then its buffer and the request close as usual. Nothing is frozen by an upgrade; what one ends is the work in flight
  on old requests (a claim, a sealed buffer the seat had not released, a release nobody had opened). To lose none of it,
  stop creating requests (the clients) one deadline before the upgrade and let what is in flight conclude. Readers of
  answers (`account::answer`, `result`, `negative`, `fees`, `template_bytes`; the escrow program's evidence) read the
  retired layouts too, so an answer from before the upgrade is still one after it.
- **A new layout.** Bump the magic, append the fields, put the outgoing (magic, head length) at the front of
  `RETIRED`, give each new field its default for the older layouts (read through a function, as `prover_pay` and
  `builder_account` do), and extend `retired_layouts_read_with_todays_offsets_and_defaults` in the wire crate. A layout
  leaves `RETIRED` only once `getProgramAccounts` with its magic at offset 0 returns nothing on every cluster the
  program runs on.
- **The mint never changes.** The DREGG mint is the build's (`chain::DREGG_MINT`, `SOL_PQTLSN_DREGG_MINT` at build
  time), not stored per request: `Settle` and `CloseRequest` take only the running build's mint, so an upgrade to a
  build with another mint freezes every funded escrow (nothing settles or closes; the escrow is untouched) until a
  build with the old mint runs again. One cluster, one mint, for good: `python3 sol/mainnet.py mints RUNNING NEW`
  (and `preflight --so NEW --program $P`, against the deployed program) refuses a `.so` that pins another mint than
  the one the cluster runs.
- **The upgrade tests** (`sol/client/tests/e2e.rs`) load earlier builds from `sol/target/deploy/upgrade/`:
  `requests_of_the_previous_layout_settle_and_close_after_an_in_place_upgrade` funds five requests (fulfilled,
  released, committed, claimed, open) under the previous layout's build, upgrades at the same program id, and settles
  and closes them all; `an_upgrade_to_another_builders_wallet_does_not_redirect_funded_shares` does the same across a
  build with another `SOL_PQTLSN_BUILDER`; `an_upgrade_to_another_mint_freezes_funded_escrows_and_the_preflight_refuses_it`
  upgrades to a build with another `SOL_PQTLSN_DREGG_MINT`, shows the escrow frozen, and runs `mainnet.py mints` on
  the two binaries. Build them, the first from a commit export of the last commit of the
  previous layout (v11: `72b940e`):

  ```sh
  git archive 72b940e | tar -x -m -C /tmp/v11 && cd /tmp/v11/sol/program && \
    CARGO_TARGET_DIR=/tmp/v11-target cargo-build-sbf --arch v3 --sbf-out-dir /tmp/v11-so -- --ignore-rust-version
  cp /tmp/v11-so/pqtlsn_sol_program.so <repo>/sol/target/deploy/upgrade/pqtlsn_sol_program_v11.so   # or SOL_PQTLSN_PREV_SO
  cd <repo>/sol/program && SOL_PQTLSN_BUILDER=D2ZcUbtpG5sKq7XLeB4YnpNnTGSptKCxTddoNeydzJQq \
    cargo-build-sbf --arch v3 --sbf-out-dir ../target/deploy/upgrade/other -- --ignore-rust-version
  mv ../target/deploy/upgrade/other/pqtlsn_sol_program.so ../target/deploy/upgrade/pqtlsn_sol_program_other_builder.so
  SOL_PQTLSN_DREGG_MINT=BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB \
    cargo-build-sbf --arch v3 --sbf-out-dir ../target/deploy/upgrade/other -- --ignore-rust-version
  mv ../target/deploy/upgrade/other/pqtlsn_sol_program.so ../target/deploy/upgrade/pqtlsn_sol_program_other_mint.so
  cargo-build-sbf --arch v3 -- --ignore-rust-version    # the default build again, for the other tests
  ```

  Its own target directory for the export: a second tree built in the shared target can come out "Fresh" with the
  first tree's binary. Before a real upgrade, run them with `SOL_PQTLSN_PREV_SO` set to the `.so` the cluster runs
  (`solana program dump`).
- **Seats** are `PQSLSEA2` (369 bytes) since the seat account names the seat's link key (`seat::LINK_KEY`,
  DESIGN.md §2) and keeps the first Jorts key and expiry its address was derived from (`seat::FIRST_*`), so it
  opens its own address. A `PQSLSEA1` seat (289 bytes) names none and is retired by an upgrade to this layout: no request
  is created, committed or released under it and it cannot be attested or rotated; `CloseSeat` returns its rent to
  its owner, and `Settle` still reads its owner for a release it made before the upgrade. A request naming one
  that is not yet released at the upgrade expires with every amount back. Each seat's owner creates its seat
  again (`create-seat --link-key`), at a new address: whoever pinned the old address (a consumer, a feed's seat
  list, an escrow) pins the new one.
- **Seats before that** (`PQSLSEA1`) hold rent and no tokens, and their layout had not changed since v9 but for the tombstone:
  v9 and v10's `CloseSeat` left 8 bytes naming nobody, v11's 40 bytes naming the owner (`seat::owner`). An 8-byte
  tombstone is never named by an unsettled request (those builds closed a seat only when no unsettled request named
  it), so `Settle` never needs its owner. A future seat layout change keeps `CloseSeat` and `seat::owner` reading the
  old one.
- **The other programs** are upgraded in place too, under the same rule: the instructions that pay out, refund and
  close keep reading every layout of their own accounts a cluster holds. None has a retired layout yet: each has had one
  layout of its own accounts since its first deployment (devnet, `3adde9d`; the lockfile attestation's `PQLKATT1`
  preceded it and was never deployed), and none of their sources changed between the devnet build (`c93de48`) and
  this one. When one changes, it gets what the requests have: a magic per layout, a retired list, defaults for the new
  fields, and an upgrade test funding its accounts under the previous build. What holds money, and what releases it:
  - the escrow: a bet's vault (both stakes), paid by `Settle` (the window or the expiry passed), `Concede`, or returned
    by `Cancel`/`Close`. These read the bet, the vault and token accounts; the evidence reads requests through
    `account::request::layout`/`answer` (retired layouts included) and the request's seat only by the address the bet
    stored.
  - the lockfile attestation: the bounty escrow, deposited at `Seal`, paid per `Fill` and flag, returned by `Reclaim`
    (after the deadline or the conclusion; the watch pool after `WATCH_UNTIL`) and `Close`. An attestation still
    `POSTING` holds rent only.
  - the feeds program: a sponsorship's vault, paid at `Record`, returned by `Withdraw` after the notice and by
    `CloseSponsorship`. A tally and a signed value hold rent only.
  - the registry sentry holds rent only.

  An upgrade of this program that retires a seat layout (`PQSLSEA1` above) reaches them in two ways only: where they
  check that a seat is live, all at creation or at a new reading (the escrow's `Propose`, the feeds' `Sponsor`,
  `CreateTally` and every feeds reading, `pqtlsn_feeds_read::reading`), and in that a retired seat releases nothing
  new, so no new evidence names it. So nothing they hold is stranded, and what was in flight ends as its rules say: a bet with no bit set refunds both parties at its expiry (`outcome`, row 6) unless one concedes; a sponsorship
  of a retired seat earns nothing more and its funder withdraws it; a tally that cannot reach its quorum is VOID at its
  expiry; an attestation whose sentry lists only retired seats lapses at its deadline and `Reclaim` returns the
  bounties. The parties pin the seats' new addresses in what they create next.

## Mainnet (prepared; not done)

Nobody deploys to mainnet or sends a mainnet transaction until ember says so. This is the procedure for that day,
every step but the deploy and the upgrade checked read-only against mainnet on 2026-12-10 by `sol/mainnet.py`
(standard-library Python; it sends only the read methods it lists, so it cannot sign or send anything).

**What goes to mainnet.** sol-pqtlsn alone, with attested seats: one program. The escrow, the lockfile
attestation, the feeds, the registry sentry and the example consumer stay on devnet.

**What a user trusts**, stated where they will read it (the page, `pqtlsn_sol_wire::cluster::MAINNET_NOTICE`,
which every client prints and which `--mainnet-public-and-upgradeable` acknowledges):
- the upgrade authority, `9WzXc4RnZuaNdSGyDzKsF71ALyFmCTAT1h5mMJCW9zsB` (ember). A new binary can do anything with
  the accounts the program owns: change what a request pays and to whom, write any answer, close accounts, accept
  other attestations. What a funded request stored (its fees, the builders' shares and wallet) binds honest
  upgrades only. An attestation names the program id, not the binary, so an upgrade keeps every attested seat.
- the one public seat, an Intel TDX confidential VM ember operates: its attestation says which image it runs
  (the measurement on the page) on a platform Intel's collateral rates; it sees the response, as a seat does.
- that seat's RPC provider, Helius, one provider: the seat trusts it for its view of the chain.
- every response a request opens is public, on-chain, for good.

### What the upgrade authority can and cannot do

From the outside review of money across upgrades (2026-12-10), against the program's source. With no timelock and
no second signature, the authority can deploy code that:
- signs Token-2022 transfers as any request PDA (each stores its requester, nonce and bump) and drains its whole
  escrow anywhere, whatever its outcome, bond, fees, builders' wallet, settled flag or layout;
- writes any request's state, answer or amounts, and closes any account the program owns (requests, seats,
  attestations, buffers, collateral) to wherever it likes;
- changes the mint or token program it assumes (and an honest upgrade to another mint freezes every escrow:
  "Upgrading in place"), the builders' rate and wallet for later requests, the attestation root, the accepted
  measurements, and every rule a seat or a request is checked by;
- so deceives any program that trusts this one's accounts, though it still cannot make a real Jorts or ML-DSA
  signature without the seat's key.

What a funded request stored (its fees, the builders' shares and wallet) and the retired-layout readers bind
honest upgrades only. The authority cannot, by holding that authority: spend users' wallets or their token
accounts outside the escrows (their owners are not the program's PDAs); change DREGG's supply or freeze it (the
mint has no mint or freeze authority); undo a transfer that landed or reopen an escrow that closed; learn a seat's
private keys, a prover's unpublished pad or a request's private bytes from the chain; or write another program's
accounts (it reaches them only through what they trust of this one).

### What the owner needs

- a new program keypair, outside the repository: `solana-keygen new -o ~/keys/sol-pqtlsn-mainnet-program.json`
  (its address is the program id);
- the upgrade authority's keypair file (`9WzX…`); it signs the deploy and each upgrade (`solana program upgrade
  --sign-only` lets it sign offline). It holds 0 SOL today and needs none: the fee payer pays;
- a fee-payer keypair holding at least 2.10 SOL for the deploy (below; about 1.05 SOL of it comes back when the
  write buffer closes) and about 0.06 SOL for the public seat;
- the Helius key in `~/.helius-key`. Put the endpoint in a Solana CLI config file of its own, so the key is in no
  command line, shell history or log (`printf` is a shell builtin: the key is in no process's arguments):

  ```sh
  umask 077; printf 'json_rpc_url: "https://mainnet.helius-rpc.com/?api-key=%s"\nkeypair_path: %s\ncommitment: confirmed\n' \
    "$(cat ~/.helius-key)" ~/keys/mainnet-payer.json > ~/keys/solana-mainnet.yml
  ```

### 1. Build, from a commit

From an export of the commit (never the shared working tree), with no build variable set: no
`SOL_PQTLSN_DREGG_MINT` (the program pins mainnet's `XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump`), no
`SOL_PQTLSN_BUILDER` (it pins the builders' `J2pW9PQdkJTy2PTzdFUnYFHgbT8btCaY7ZqYHpMFJF5G`) and no
`--features attest-test-root` (it pins Intel's SGX root; a test-root build with mainnet's mint does not compile):

```sh
C=<commit>; W=/tmp/pqtlsn-mainnet-$C
mkdir -p $W/src && git -C ~/dev/pqtlsn archive $C | tar -x -m -C $W/src
cd $W/src/sol/program && env -u SOL_PQTLSN_DREGG_MINT -u SOL_PQTLSN_BUILDER -u PQTLSN_TEST_ROOT_PROGRAM \
  CARGO_TARGET_DIR=$W/target cargo-build-sbf --arch v3 --sbf-out-dir $W/deploy -- --ignore-rust-version --locked
python3 $W/src/sol/mainnet.py so $W/deploy/pqtlsn_sol_program.so     # five "ok": mint, builders, no test mint, Intel root, no test root
shasum -a 256 $W/deploy/pqtlsn_sol_program.so
```

Toolchain: `cargo-build-sbf 4.0.0` with platform-tools v1.53 (`cargo-build-sbf --version` prints both); the
`sol/Cargo.lock` of the commit (`--locked`); the fixed directory above (`/tmp/pqtlsn-mainnet-<commit>`), so every
builder's paths are the same. **Build the mainnet `.so` on Linux x86_64**, and check it on Linux (or in a Linux
container): platform-tools' prebuilt `core` library carries the paths it was itself built at, `/home/runner/…` in the
Linux distribution and `/Users/runner/…` in the macOS one, in its panic locations. Checked 2026-12-10 with this
step verbatim at `2ff9ed5`: the Mac and persvati (Debian) gave the same size, 156,448 bytes, and 521 differing
bytes (`8ef2b514…` against `fc42d41e…`), the macOS build holding the `/Users/runner` paths and the Linux one the
`/home/runner` ones. Building twice on one machine gives the same bytes (`DEVNET.md`). Two Linux machines are
expected to agree (one toolchain binary, one path) but have not been compared yet.

### 2. Preflight, read-only

```sh
python3 sol/mainnet.py preflight --so $W/deploy/pqtlsn_sol_program.so --payer $(solana-keygen pubkey ~/keys/mainnet-payer.json)
```

It checks, against mainnet (by its genesis hash, `5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d`):
- the `.so` (as `so` above);
- the DREGG mint: Token-2022, 6 decimals, no mint authority, no freeze authority, and no extension but the
  metadata pointer and the metadata (anything else, a transfer fee or hook, a permanent delegate, a default frozen
  state, would change what a transfer does; the program handles none of them);
- the builders' associated account `4BwRQ4xgjqudLcrng3GwmiDN3KcAxW1DeY9wAxwbhy87`: exists with no extension but
  `ImmutableOwner`, or does not yet (2026-12-10: it does not). Then the first `pqtlsn-sol create-request` creates it
  (`CreateIdempotent`, its payer paying 0.00076735 SOL once), or the builders create it first:
  `spl-token create-account --owner J2pW9PQdkJTy2PTzdFUnYFHgbT8btCaY7ZqYHpMFJF5G XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump --program-2022 --fee-payer <KEYPAIR>`;
- the feature gates the program needs: SBPFv3 deployment and execution (`5cC3foj77CWun58pC51ebHFUWavHWKarWyR5UUik7dnC`)
  and the secp256r1 precompile (`srremy31J5Y25FrAApwVb9kZcfXbusYMMsvTK9aWv5q`), both active on 2026-12-10;
  `enable_tx_v1` (`txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL`, optional: `open`, `release` and long
  `create-request`s fit one v1 transaction) is active too;
- the balances of the upgrade authority and the fee payer; the rent of every account at the day's rate; the day's
  priority fees.

### 3. Deploy

```sh
solana -C ~/keys/solana-mainnet.yml program deploy $W/deploy/pqtlsn_sol_program.so \
  --program-id ~/keys/sol-pqtlsn-mainnet-program.json \
  --upgrade-authority <path to the 9WzXc4Rn… keypair> \
  --fee-payer ~/keys/mainnet-payer.json \
  --with-compute-unit-price <micro-lamports, the preflight's "medium" or higher> \
  --use-rpc --max-sign-attempts 50
P=$(solana-keygen pubkey ~/keys/sol-pqtlsn-mainnet-program.json)
python3 sol/mainnet.py preflight --program $P     # "upgrade authority 9WzXc4RnZuaNdSGyDzKsF71ALyFmCTAT1h5mMJCW9zsB" must read ok
python3 sol/mainnet.py verify --program $P --so $W/deploy/pqtlsn_sol_program.so
```

The deploy writes the program in about one transaction per 985 bytes (devnet's deploy of 148,752 B paid 151
signatures): about 412 transactions, 0.00206 SOL of base fees, plus the compute-unit price times the units the CLI
asks for in each. If it stops part way, `solana program deploy` prints the buffer's keypair phrase: rerun with
`--buffer <that keypair>` to resume, or `solana program close <BUFFER>` to take the rent back.

Then: set `MAINNET.program` in `crates/pqtlsn-sol-wire/src/cluster.rs` and the mainnet entry of the page's
clusters (`seat/web/chain.js`, `explorer/clusters.js`) to `$P`, so `--cluster mainnet` and the page find it.

### How anyone checks the deployed bytes

```sh
python3 sol/mainnet.py verify --rpc https://api.mainnet-beta.solana.com --program <id> --so <your build of the commit>
```

reads the ProgramData account and compares: the cluster's program is the file's bytes, and every byte after them
(an upgrade to a smaller binary leaves some) is zero. `solana program dump <id> out.so` gives the same bytes for a
manual comparison. The commit, the toolchain and the `.so`'s SHA-256 of each deployment go in a table here, as
`DEVNET.md` keeps them. Not done: a verified-build registry entry (`solana-verify`, OtterSec's), which runs the build
in a pinned container; its use with this repository's layout (the program's path dependencies outside `sol/`) is
untried.

### Rent and what the owner funds

`getMinimumBalanceForRentExemption` on mainnet, 2026-12-10 23:26 UTC: 2,575 lamports a byte (an empty account
329,600). `python3 sol/mainnet.py preflight` prints the day's.

| account | bytes | SOL | who pays, and when it comes back |
|---|---:|---:|---|
| ProgramData (the 405,928-byte `.so` + 45) | 405,973 | 1.045710075 | the deploy's fee payer; back if the program is closed |
| deploy (and upgrade) write buffer | 405,965 | 1.045689475 | the fee payer, during the deploy only |
| program account | 36 | 0.000422300 | the fee payer, for good |
| seat | 369 | 0.001279775 | its owner; back at `CloseSeat`, less the 40-byte tombstone kept at its address (0.000432600) |
| seat attestation record (`PQSLATT3`) | 512 | 0.001648000 | the seat's owner |
| PCK CA record (one: the Platform or Processor CA) | 110 | 0.000612850 | whoever posts the collateral first |
| CRL record (Intel's root CA, the PCK CA) | 3,842 each | 0.010222750 each | the same |
| TCB info record (per FMSPC) | 3,395 | 0.009071725 | the same |
| QE identity record | 430 | 0.001436850 | the same |
| collateral buffer (the largest document) | 10,240 | 0.026697600 | its poster, while a document is posted |
| request, one query, no template bytes | 2,160 | 0.005891600 | `CreateRequest`'s payer; back at `CloseRequest` |
| request, eight queries, 4,096 template bytes | 12,160 | 0.031641600 | the same |
| request escrow (a Token-2022 account) | 165 | 0.000754475 | the same |
| response buffer for a 16.5 kB response | 16,897 | 0.043839375 | the prover; back at `CloseBuffer` |
| the builders' associated token account | 170 | 0.000767350 | once, by whoever creates it |

**The owner funds**: 2.092 SOL in the fee payer for the deploy, of which 1.046132 stays locked in the program and
1.045689 comes back when the buffer closes, plus about 0.002 SOL of fees and the priority fee; and for the public
seat 0.034 SOL locked (the seat, its attestation, one PCK CA, two CRLs, one TCB info, the QE identity: 34,494,700
lamports) plus 0.027 SOL in flight while a collateral document is posted, plus transaction fees for every release
and collateral refresh. Total locked about 1.081 SOL; about 2.16 SOL in hand on the day.

### Priority fees

Mainnet transactions compete for block space; one without a priority fee may wait or be dropped. On 2026-12-10
(Helius `getPriorityFeeEstimate`, for the loader and Token-2022) the levels were: low 0, medium 7,772, high 57,283,
very high 1,242,095 micro-lamports a compute unit. `solana program deploy` takes `--with-compute-unit-price`;
`pqtlsn-sol` takes `--priority-fee` on every command (a legacy transaction's `SetComputeUnitPrice` beside its
1,400,000-unit limit, a v1 transaction's priority fee over the same limit: at 7,772 that is 10,881 lamports a
transaction), and resends a transaction the cluster has not seen every 2 s until its blockhash expires (review M3).
The attested seat's releases take `chain.priority_fee` in its configuration (micro-lamports a compute unit over a
200,000-unit limit: at 7,772, 1,555 lamports a release; 0, the default, sends today's transaction), and its sends
are decided by the chain too: a lost answer is not a failure, and a release is posted again until the request shows
it, never once its window has passed.

### Upgrading on mainnet

"Upgrading in place" above holds; on mainnet, in this order:

1. Build the new commit as in step 1, run the upgrade tests against the program mainnet runs
   (`solana -C ~/keys/solana-mainnet.yml program dump $P prev.so`, then `SOL_PQTLSN_PREV_SO=prev.so`), and preflight
   with both `--so` and `--program $P`: it refuses a build that pins another mint than the program it replaces
   ("Upgrading in place", "The mint never changes").
2. Drain: say on the page that requests are paused, stop the public seat from admitting new sessions, and wait
   until `python3 sol/mainnet.py requests --program $P` shows nothing open, claimed, committed or released and
   unsettled (it prints the latest deadline among the unsettled; at most `MAX_DEADLINE_SLOTS` ahead). What is not
   drained is not stranded: a retired layout's requests settle at once ("Upgrading in place"), but their work in
   flight ends.
3. Write the new binary to a buffer and check it before it becomes the program:
   ```sh
   solana -C ~/keys/solana-mainnet.yml program write-buffer $W/deploy/pqtlsn_sol_program.so \
     --with-compute-unit-price <µlamports> --use-rpc --max-sign-attempts 50          # prints BUFFER
   solana -C ~/keys/solana-mainnet.yml program dump BUFFER buffer.so && cmp buffer.so $W/deploy/pqtlsn_sol_program.so
   ```
   If the new `.so` is larger than the ProgramData holds, `solana program extend $P <bytes>` first (2,575 lamports a
   byte; at least 10,240 bytes at a time on some clusters, `DEVNET.md`).
4. `solana -C ~/keys/solana-mainnet.yml program set-buffer-authority BUFFER --new-buffer-authority 9WzXc4RnZuaNdSGyDzKsF71ALyFmCTAT1h5mMJCW9zsB`
   (if another key wrote it), then `solana -C ~/keys/solana-mainnet.yml program upgrade BUFFER $P --upgrade-authority <path>`.
5. `python3 sol/mainnet.py verify --program $P --so $W/deploy/pqtlsn_sol_program.so`, add the row to the
   deployments table, and lift the pause.

## Local validator, as run

```sh
W=/tmp/pqtlsn-sol-validator; mkdir -p $W && cd $W
solana-keygen new --no-bip39-passphrase -o payer.json; solana-keygen new --no-bip39-passphrase -o program.json
pqtlsn-sol local-accounts --out accounts --owner $(solana-keygen pubkey payer.json) > accounts.flags
nohup solana-test-validator --ledger ledger --reset --quiet --rpc-port 18899 --faucet-port 19900 \
  --bpf-program $(solana-keygen pubkey program.json) ../sol/target/deploy/pqtlsn_sol_program.so \
  $(tr '\n' ' ' < accounts.flags) > validator.out 2>&1 & echo $! > validator.pid
solana -u http://127.0.0.1:18899 airdrop 100 $(solana-keygen pubkey payer.json)
pqtlsn-sol demo --rpc http://127.0.0.1:18899 --program $(solana-keygen pubkey program.json) \
  --keypair payer.json --token <token account from accounts.flags> --size 1024
kill $(cat validator.pid)
```

v1 transactions (SIMD-0385, up to 4,096 bytes), which `pqtlsn-sol open` and `release` use when the
cluster's `enable_tx_v1` feature is active, need Agave 4.5 or later. `solana-test-validator` 4.0.2 does
not know the feature, so the CLI sends legacy transactions there. Agave 4.5.0-rc.1 is installed beside
the active 4.0.2 at `/Users/ember/tools/agave-4.5/solana-release/bin/`; for a local run with v1
transactions, start that `solana-test-validator` by absolute path in the recipe above.
