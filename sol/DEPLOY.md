# Deploying sol-pqtlsn (prepared; not done)

**Status: not deployed, under independent review; do not deploy this commit.** The reviews' high findings
(F1 to F4, G1, G2) have fixes in this commit that the reviewers have not yet re-read. Known open, each line
removed when its fix lands:
- No instruction returns a seat's stake; it is locked forever (review F8a).
- A seat that double-signed escapes slashing by rotating its key first (F8b).
- Seat keys are not bound into the signed statement; off-chain verifiers rely on `verify` refusing a repeated
  key and on `--pin` listing each seat's key in order (G2, part 3).
- The Shamir sharing of the traffic secret at release is computed outside the Lean-emitted programs.
- With the prover's pad gone, one seat holds the server traffic key during a two-party session; with a
  network attacker it can get forged records committed (review-3 H1).
- A prover is paid in full for a server alert it provoked, without fetching anything (H2).
- Idle seats, and seats that post a wrong share, are paid (H3).

Medium and low findings of the third review (M1 to M3, L1 to L7) are also open.

Deployment to devnet or mainnet is ember's decision. Nothing below has been run against devnet; it
has been run end to end against a local `solana-test-validator` (Agave 4.0.2).

## Build

```sh
cd sol/program
cargo-build-sbf --arch v3 -- --ignore-rust-version          # mainnet DREGG mint pinned
SOL_PQTLSN_DREGG_MINT=<devnet test mint> cargo-build-sbf --arch v3 -- --ignore-rust-version   # devnet
```

Toolchain used for every figure here: `cargo-build-sbf 4.0.0`, platform-tools v1.53 (rustc 1.89.0),
SBPF v3. The mainnet build at the time of writing is 150,552 B. The program needs no heap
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
- program data of about 150.6 KB: 0.388 SOL, refundable on close;
- a request account (the head and opening state, about 2.8 KB): about 0.01 SOL, refunded to the
  requester by `CloseRequest` after settlement;
- a seat set: 3.7 KB.

Then, once, from the program's upgrade authority (the deploying key, unless you passed
`--upgrade-authority`):
- `InitConfig`, with the treasury token account and the shares. Burn plus treasury may not exceed
  2,000 bps; this is a program constant.
- `RegisterServer` for each pinned server.
- `CreateSeatSet` with each seat's Jorts Everyday80 public key, and `DepositStake` from each seat owner.

`InitConfig` must be signed by the program's upgrade authority: the program reads its own
ProgramData account (the upgradeable loader's address for the program id) and refuses any other
signer, so nobody can front-run the deploy and take the admin seat. Its signer becomes the admin,
and only the first call succeeds (the config is a PDA). A program deployed `--final` (no upgrade
authority) cannot be configured: configure first, then make it immutable if you want to.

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
  --keypair payer.json --token <token account from accounts.flags> --treasury <treasury account> --size 1024
kill $(cat validator.pid)
```
