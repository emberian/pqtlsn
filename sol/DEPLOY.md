# Deploying sol-pqtlsn (prepared; not done)

**Status: not deployed, under independent review; do not deploy this commit.** The reviews' findings
(F1 to F8, G1 to G3, and the third review's H1, M1 to M3, L1 to L7) have fixes in this commit that the
reviewers have not yet re-read. A session on-chain has one seat: the seat sets (and with them H3, a wrong
share among `t`) were cut (`pqtlsn-research/MULTI_SEAT_ON_CHAIN_PARKED_2026-12-09.md`). A release whose
masked secret, xor the pad posted at `Seal`, does not open the statement's secret commitment lands nothing,
and the request expires with the seat silent.

Open design questions the code does not settle: a chain-ordered request is one record, at most 16 KB; who
holds the program's upgrade authority (design v4 §10 item 1). The program is deployed upgradeable (devnet today):
whoever holds that authority can change it. A funded request pays the builders' amounts it stored, so a new rate
applies only to requests funded after an upgrade; the builders' wallet is not stored in the request, so a new
`SOL_PQTLSN_BUILDER` receives the share of every request settled after the upgrade, old ones included (review F3).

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
configuration account or instruction that changes the rate or the wallet; a request stores the amounts it was funded
with, so only requests funded after an upgrade see a new rate, but every request settled after an upgrade pays the
build's wallet then.

### Upgrading across a layout change

The program reads only its current request layout (`account::request::MAGIC`, `HEAD_LEN`; v11 is `PQSLREQB`, 1,008
bytes). After an in-place upgrade to a new layout, every instruction refuses a request of the old one: `Settle` and
`CloseRequest` of a request funded before the upgrade fail, and its escrow and rent stay locked until a build that reads
it is deployed (review F2). So before such an upgrade: stop creating requests, then settle and close every request the
program owns (each becomes eligible by its deadline, at most `MAX_DEADLINE_SLOTS` after its creation, then
`CLOSE_GRACE` for a stranger's close), and check that `getProgramAccounts` with the old magic returns nothing. A layout
change that cannot wait for that needs a build carrying a reader of the old layout for `Settle`, `CloseBuffer` and
`CloseRequest`.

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
