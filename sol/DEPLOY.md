# Deploying sol-pqtlsn (prepared; not done)

**Status: not deployed, under independent review; do not deploy this commit.** The reviews' findings
(F1 to F8, G1 to G3, and the third review's H1, M1 to M3, L1 to L7) have fixes in this commit that the
reviewers have not yet re-read. A session on-chain has one seat: the seat sets (and with them H3, a wrong
share among `t`) were cut (`pqtlsn-research/MULTI_SEAT_ON_CHAIN_PARKED_2026-12-09.md`). A release whose
masked secret, xor the pad posted at `Seal`, does not open the statement's secret commitment lands nothing,
and the request expires with the seat silent.

Open design questions the code does not settle: a chain-ordered request is one record, at most 16 KB; who
holds the program's upgrade authority (design v4 §10 item 1). The program is deployed upgradeable (devnet today):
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
```

### The builders' fee destination

The program pays the builders' fee (5% of each fee paid at settlement, `request::BUILDER_BPS`; README "Fees") to the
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
SBPF v3. The mainnet build of the seat-set program was 150,552 B; the one-seat program is 147,192 B
(Mac, 2026-12-09). The program needs no heap
(`no_allocator`), and the build reports no stack frame over 4 KB.

Checked on 2026-12-09 with `solana feature status` on devnet and mainnet-beta (not assumed):
- active on both: SBPFv3 deployment (SIMD-0178/0189/0377), the secp256r1 precompile, and the
  curve25519, alt_bn128 and Poseidon syscalls;
- inactive on both: `big_mod_exp`, `remaining_compute_units`, and the CPI nesting raise to 8;
- `sol_sha256` and `sol_keccak256` are baseline and have no feature gate.

Mode C uses only `sol_sha256`, `sol_keccak256`, the clock and rent sysvars, and CPIs to System and
Token-2022, which are nested at most 3 deep through the example consumer.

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
build is held apart three ways, each checked by the compiler or the program, not by this page:

- it must name, at build time, the one program id it serves attested seats at (`PQTLSN_TEST_ROOT_PROGRAM`, base58);
  deployed under any other id it refuses every attested-seat instruction (`Custom(30)`), so a test-root `.so`
  uploaded to a production id accepts nothing;
- it must pin a test mint (`SOL_PQTLSN_DREGG_MINT`): a build with mainnet's mint and the test root does not compile;
- its id may not be the devnet default program's (`6XuB9BsdVnwpGC8d8RdfE9yJ5n3ersiJExCHZDhQd55u`): that does not
  compile either.

Every attestation record holds the SHA-256 of the root that verified it (`attestation::ROOT`), and a consumer passes
the root it accepts to `pqtlsn_sol_wire::attest::attested_seat` (`INTEL_ROOT` for real TDX), so a test-root record
is never read as Intel's, whichever program wrote it.

```sh
PQTLSN_TEST_ROOT_PROGRAM=<the test program's id> SOL_PQTLSN_DREGG_MINT=<test mint> \
  cargo-build-sbf --manifest-path program/Cargo.toml --sbf-out-dir /tmp/attest-test --features attest-test-root -- --ignore-rust-version
```

The LiteSVM tests load it from `SOL_PQTLSN_ATTEST_SO` (default `target/deploy/pqtlsn_sol_program_attest_test.so`) at
the id in `PQTLSN_TEST_ROOT_PROGRAM`, which they read at run time too. Before deploying a production build, check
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

Rent quoted by devnet `solana rent` on 2026-12-09:
- program data of about 147 KB: about 0.38 SOL, refundable on close;
- a request account (the head and opening state, about 2.2 KB for one query) and its 165-byte escrow:
  refunded to whoever paid them (`CreateRequest`'s payer, recorded in the request) by `CloseRequest`
  after settlement, which the requester may post at once (`pqtlsn-sol close-request`; the example
  consumer's `Close`) and anyone after `CLOSE_GRACE` (216,000 slots);
- a seat (289 B; 2,118,360 lamports at 5,080 a byte): refunded to its owner by `CloseSeat` once no
  unsettled request names it, less an 8-byte tombstone's rent (690,880 lamports) kept at the seat's address
  for good, so that the address never names another seat; seat fees are paid at settlement straight to a
  token account of the owner, so a seat holds no vault;
- a pool request's template bytes (at most 4,096) add their rent to the request's;
- a response buffer (the response's records plus 32 bytes; 16,897 B, 0.0865 SOL, for a 16.5 kB response):
  fronted by the prover at `Commit`, returned to it by `CloseBuffer` (anyone, after settlement).

Then each seat's owner, from its own key:
- `CreateSeat` with the seat's Jorts Everyday80 public key and expiry (`pqtlsn-sol create-seat`; a seat
  holds no stake). The owner signs: nobody can make a seat in someone else's name.

There is nothing else to configure: no admin, no configuration account and no server registry. Each
request names its server (name and key; the program computes the pin), its fees as absolute amounts,
and its template, so the program can be deployed `--final`.

## Upgrading in place

The program is upgradeable, on devnet and on mainnet (ember's decision), and an upgrade must never strand what an
earlier build funded. Each build keeps this:

- **Requests.** The request head is append-only (`account::request::Layout`): a new layout only adds fields after the
  old head, and the tail (queries, opening state, result rows, template bytes) follows the head as before. Each build
  lists the earlier layouts it can still meet on a cluster in `request::RETIRED`: today v11 `PQSLREQB` (head 1,008),
  v10 `PQSLREQA` (1,000) and v9 `PQSLREQ9` (984), the last two deployed on devnet (`DEVNET.md`). `Settle`,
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
- **The upgrade tests** (`sol/client/tests/e2e.rs`) load earlier builds from `sol/target/deploy/upgrade/`:
  `requests_of_the_previous_layout_settle_and_close_after_an_in_place_upgrade` funds five requests (fulfilled,
  released, committed, claimed, open) under the previous layout's build, upgrades at the same program id, and settles
  and closes them all; `an_upgrade_to_another_builders_wallet_does_not_redirect_funded_shares` does the same across a
  build with another `SOL_PQTLSN_BUILDER`. Build them, the first from a commit export of the last commit of the
  previous layout (v11: `72b940e`):

  ```sh
  git archive 72b940e | tar -x -m -C /tmp/v11 && cd /tmp/v11/sol/program && \
    CARGO_TARGET_DIR=/tmp/v11-target cargo-build-sbf --arch v3 --sbf-out-dir /tmp/v11-so -- --ignore-rust-version
  cp /tmp/v11-so/pqtlsn_sol_program.so <repo>/sol/target/deploy/upgrade/pqtlsn_sol_program_v11.so   # or SOL_PQTLSN_PREV_SO
  cd <repo>/sol/program && SOL_PQTLSN_BUILDER=D2ZcUbtpG5sKq7XLeB4YnpNnTGSptKCxTddoNeydzJQq \
    cargo-build-sbf --arch v3 --sbf-out-dir ../target/deploy/upgrade/other -- --ignore-rust-version
  mv ../target/deploy/upgrade/other/pqtlsn_sol_program.so ../target/deploy/upgrade/pqtlsn_sol_program_other_builder.so
  cargo-build-sbf --arch v3 -- --ignore-rust-version    # the default build again, for the other tests
  ```

  Its own target directory for the export: a second tree built in the shared target can come out "Fresh" with the
  first tree's binary. Before a real upgrade, run them with `SOL_PQTLSN_PREV_SO` set to the `.so` the cluster runs
  (`solana program dump`).
- **Seats** (`PQSLSEA1`) hold rent and no tokens, and their layout has not changed since v9 but for the tombstone:
  v9 and v10's `CloseSeat` left 8 bytes naming nobody, v11's 40 bytes naming the owner (`seat::owner`). An 8-byte
  tombstone is never named by an unsettled request (those builds closed a seat only when no unsettled request named
  it), so `Settle` never needs its owner. A future seat layout change keeps `CloseSeat` and `seat::owner` reading the
  old one.
- **The other programs.** The escrow (`pqtlsn-escrow`, holds both stakes), the lockfile attestation (holds the
  bounty escrow), the registry sentry and the feeds program (holds sponsors' vaults) have each had one layout of their
  own accounts since their first commit, so nothing of theirs is retired yet; the same rule binds each when its layout
  changes: the instructions that pay out, refund and close keep reading the layouts before. Their reads of this
  program's requests go through `account::request::layout`, `answer` and `result`, which know the retired layouts.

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
