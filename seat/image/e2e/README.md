# The attested seat, end to end, with our own keys

No machine of ours can attest, and only real TDX hardware makes an Intel-signed quote. This harness
runs everything else for real: the seat image (the same UKI recipe, the same daemon code path), its
keys made inside the VM, its quote over its real image, platform and keys, its registration in one
transaction on a local validator running the program, a real prover session against a real server,
the release, and a consumer program that accepts the answer by image and platform. What is replaced, and
only that, is the platform: the quote is signed by `pqtlsn_attest::test_pki` (a throwaway PKI whose
root the program accepts only when built with `attest-test-root` for this one program id), and the
measurement registers come from the host.

    seat/image/e2e/launch.sh <scratch dir> [--cases all|setup|register,binding,main,measurement,lastleaf,twoseat,retire,outside,cmdline,esp,debug,lie,mitm,collude,clock,rollback] [--skip-build] [--providers 1]

on an x86_64 Linux machine with KVM, qemu, OVMF (`/usr/share/OVMF/OVMF_CODE_4M.fd`), swtpm,
openssl 3.5+, python3, Agave 4.5 (`AGAVE=<dir with solana-test-validator>`, for 4,096-byte v1
transactions) and `cargo-build-sbf` (`CARGO_BUILD_SBF`). Seats are forwarded to host ports from
47910 up (`E2E_SEAT_PORT=<n>` moves them, when another seat on the machine holds 47910);
`E2E_PORT_OFFSET=<n>` moves the validators' ports (38899, 48899 and what `local up` derives from them) and
the providers' (18443-18446) together, so a second run can share the machine. On persvati, from the Mac:

    ~/tools/pqtlsn/pqtlsn-remote persvati <lane> --mem 24G -- seat/image/e2e/launch.sh /home/ember/mdpool/pqtlsn/e2e-tdx

It writes `<dir>/transcript.log` (every step), `<dir>/report.json` (every case's observations),
`<dir>/logs/` (each command's output, each provider's calls) and `<dir>/vm/<name>/serial.log` (each
seat's console). Every process it starts has a PID file in `<dir>/pids` and is stopped by it (the
validators by `pqtlsn-sol local down`, through theirs); the run itself is stopped by `<dir>.pid`. Every
`pqtlsn-sol` it runs reads `<dir>/home` (`PQTLSN_SOL_HOME`): the profiles `e2e` and `fork` that
`local up` wrote, and one profiles file per prover run (`<dir>/prover-<case>.toml`: the profile with
the prover's key, the seat it proves through and its `prover` section); a session's receipt is where
`pqtlsn-sol` keeps it, `<dir>/home/e2e/receipts/<request>.pqtlsn`.

## What it sets up

- **Keys**: a requester/admin (the payer), the seat's owner, the seat's fee payer, a prover and
  another owner (the hostile host's), all `solana-keygen` files in `<dir>/keys`.
- **The program**, `cargo-build-sbf --features attest-test-root` (it runs only at
  `TEST_ROOT_PROGRAM`, which nobody holds a key for), and the example consumer (`sol/consumer`),
  both built for mainnet's DREGG mint and builders' wallet (the default build), on a fresh validator:
  `pqtlsn-sol --profile e2e local up --rpc-port 38899 --base-so <the build> --base-id TEST_ROOT_PROGRAM
  --dregg-for <the consumer's PDA> --no-seat` (the consumer is upgradeable, the payer its
  authority; `local up` makes the mint, the payer's and the consumer's DREGG accounts).
- **Three RPC providers** (`rpc_proxy.py`): TLS-terminating JSON-RPC proxies on
  `rpc-a/b/c.pqtlsn.test` (ports 18443-18445; in the image's `/etc/hosts` they are the QEMU host,
  10.0.2.2), with certificates from a test CA made for the run. Each provider's behaviour is the
  host's to switch: honest, lying, intercepting (a certificate from a CA the seat does not pin),
  colluding, or down.
- **The TEST image**: `SEAT_VARIANT=test seat/image/build.sh` (the same recipe as the published
  image, plus the cargo feature `test-quote-device`, QEMU's fw_cfg module, and this run's
  description and profiles file in the measured initrd: `/etc/pqtlsn-sol/image.toml` runs two
  deployments, `e2e` (port 47910) and `e2e-b` (port 47920), one identity each, with a pool of two
  sessions and 2,816 MiB they share; `/etc/pqtlsn-sol/profiles.toml` gives each the program, the
  validator's genesis, the three provider names, the seat entry `attested` with the test CA as its
  `rpc_roots` and `quote_device = "test"`). The image boots `pqtlsn-sol --profiles
  /etc/pqtlsn-sol/profiles.toml seat supervise /etc/pqtlsn-sol/image.toml`, which runs each identity
  as its own process. Both deployments are on the one validator: two seats of one TD on one chain. Every
  case but `twoseat` gives the host's input for `e2e` alone, so `e2e-b` is not run there. The
  published image's build refuses a binary that holds the test quote device.
- **The measurement**: `td_registers.py` emulates the registers a TD reports for this boot, from the
  image itself (`measure.py`): MRTD = SHA-384 of the OVMF code image; RTMR0 = an extend over the
  machine shape (`q35 smp=N mem=M`); RTMR1 = the OVMF PCR 4 model (the UKI's and kernel's
  Authenticode); RTMR2 = the systemd-stub PCR 11 model. The host passes them through fw_cfg
  (`opt/pqtlsn/test-td`); the seat's test device refuses them unless RTMR1 and RTMR2 equal the
  booted vTPM's PCR 4 and PCR 11, so the reported registers are those of the image that really booted.
  A consumer pins measurement version 3, two hashes, as the program computes them
  (`pqtlsn_attest::binding::{image, platform}`, `seat/image/eventlog.py`'s `image_hash`/`platform_hash`):
  the image, `SHA-256("pqtlsn/image/v3" || RTMR1 || RTMR2 || RTMR3 || MRCONFIGID || MROWNERCONFIG)`, and the
  platform it runs on, `SHA-256("pqtlsn/platform/v3" || MRTD || RTMR0 || TDATTRIBUTES || XFAM)`. Another machine
  shape is another RTMR0: the same image on another platform.
- **Host inputs**: per deployment it runs (`{"e2e": {...}, "e2e-b": {...}}`), the owner keypair, the
  fee payer and the endpoint hint, through fw_cfg (`opt/pqtlsn/host`). They are the only runtime inputs; see `sol/client/src/attested_seat.rs`
  for what an owner key lets the host do (close the seat, take its fees, set the endpoint hint) and
  what it does not (endorse a statement or release a request, read or replace the seat's keys).
- **Collateral**: `test_collateral` (an example of `pqtlsn-attest`) writes `test_pki`'s collateral as
  dcap-qvl JSON; `pqtlsn-sol seat attest collateral post --collateral FILE --root test` posts it.
- **The prover**: `pqtlsn-sol prover run --rounds 1 --request <the case's request>` under a profiles
  file naming the one seat it proves through (`tcp` the port the case forwards to that VM): it answers
  the consumer's request, runs the session, commits, opens and settles. It answers that request only:
  a request an earlier case left open (its seat gone, or refusing) is never a later case's.
- **The hostile host's own seats** (a seat of another key naming an attested seat's link key; a copy
  of an attested seat on the host's validator): `hostile_seat`, an example of `pqtlsn-sol-client`
  (`pqtlsn-sol seat create` makes a seat only with keys it draws itself).

## The cases

| Case | What happens | Passes when (observed on-chain or on the console) |
|---|---|---|
| register | Collateral past its nextUpdate, then a revoked PCK, then an OutOfDate TCB level are posted in turn while the seat retries its registration; then good collateral | the program refuses each (its `attestation refused` log), no attestation account exists; then the seat's one transaction (CreateSeat + precompile + RegisterAttestedSeat) lands and the attestation names the seat's key, its link key hash and the harness's measurement; the image's other deployment, which the host's input does not name, exits and the supervisor does not start it again |
| main | The consumer is set to any seat with this image on this platform; it asks, a prover runs a real session (api.kraken.com) with the seat, which endorses its statement, and commits; the seat releases from inside; the prover opens; the consumer takes the answer | prover exit 0, the seat's release transaction, the request FULFILLED, `consumer use-attested` succeeds, the receipt verifies pinned to the seat's link key |
| binding | Straight after the registration (a quote registers only while the slot hash it binds is among the last 512), the host replays the registered quote, with its slot, for a seat of another Jorts key and the same link key | the program refuses: REPORTDATA is not that seat's binding; no attestation |
| measurement | The same image under another machine shape (4 vCPUs: RTMR0 differs, so another platform) registers and serves; its quote names the published image on the other platform | the consumer refuses the answer: `PLATFORM` (`Custom(14)`). Then a request names the first seat while the prover is sent to this VM (the host answering in a seat's place): the prover, which read the first seat's link key hash from its account, leaves at the hello and nothing is committed. Then a firmware roll and disclosure day by the consumer's authority (`consumer set-attested`): the prover's key setting the policy is refused; the other shape's platform added beside the published one, the refused answer is taken; dropped again, a fresh answer from the same seat is refused `PLATFORM` |
| lastleaf | A seat whose test platform gives it a budget of one endorsement (`endorsement_budget` in the host's test-td file; the feature is the test quote device's, which no published image has) serves one session; a second consumer request and a better-paid pool request naming it are made before that session | the first request is released; the console shows `last_endorsement_signed`, `release_posted`, then `stopped`, with the release before the stop; the supervisor's `identity_exited` says the key serves no more, its closer closes the old seat account (`seat_closed`: nothing it served can still be released), and a successor (generation 2: a fresh key, a new seat account) registers on the same port; the second request, naming the old seat, is not served and nothing is released for it. Then one prover round with the pool request naming the old seat beside the consumer's naming the successor: the first fails and is reported, the round goes on and answers the second (FULFILLED), and the run exits 1 |
| twoseat | Both deployments run in one VM (`e2e` and `e2e-b`, two ports, the host's input names both). `e2e-b`'s first process aborts 30 s after it registers (`abort_after_s`), its key has a budget of one endorsement | both register: two seats, two keys, one measurement. A session on `e2e` is released while `e2e-b` crashes (`identity_exited`: signal 6) and its successor (generation 2, a new seat) registers 20 s later; that successor serves one session, spends its key and is succeeded at once (generation 3, a new seat), which serves too; a second session on `e2e` is released; `e2e` is its first process throughout (never exited) |
| retire | A seat answers once (the answer is not taken); its instance is stopped; the owner sends `expire-seat`, then `close-seat` (needs `main`: the consumer) | the seat account is closed (its rent to the owner) and its attestation record with it (`CloseAttestation` in the same transaction); the consumer then takes the old answer (it is attested by the appraisal its request copied at Commit, whatever became of the seat) |
| outside | The host gives the seat the owner's address, not its keypair; the operator runs the `pqtlsn-sol seat attest register --create` command the seat prints, with the quote from the console, from outside; the test platform shortens the 12-hourly refresh to 60 s | the first registration is the owner's, from outside; the next is a renewal the seat's fee payer alone signed, and the record's quote slot moved forward |
| cmdline | The host starts the UKI with another command line (the image's own with `mitigations=off`; QEMU `-kernel`/`-append`, as a boot option's load options) | systemd-stub measures it (PCR 12 is not zero; in a TD: RTMR2), and the image the seat quotes, if any, is not the published one |
| esp | The host adds credential files beside the UKI on the ESP | the same |
| debug | The host launches a debug TD (TDATTRIBUTES bit 0) | the program refuses the quote: the seat never registers |
| lie | One provider forges the request's commitment once it is committed, and goes on | the seat holds its release through the disagreeing reads as through an outage, up to its backstop (`hold_wait`, about 15.5 minutes), then ends the session saying the endpoints disagree: no release transaction; the release end having passed, the prover reopens the request (attempt 1, the seat struck from it) |
| mitm | When the seat's console shows the session's response phase ended (the prover's commitment, its uploads and `Commit` through its own provider, not yet landed), the host intercepts every provider with a certificate under another CA, for 60 s, then stops | TLS fails inside the TD (the proxies log the failed handshakes), so the seat reads nothing the host shows it and posts no release while intercepted; it holds through the outage and, once it reads the real chain again, releases the prover's real commitment: the release lands after the interception ended, the request is FULFILLED and the prover exits 0. A host that intercepts for good is a seat that cannot read: its hold ends at its backstop with nothing released (as `lie` shows) |
| collude | The host owns every provider and runs its own validator with the same program, seat and request, its ledger started 3,000 slots ahead of the real chain (a seat takes no account from a chain behind a slot it has read, so a fork behind the real chain is refused as "not open"); the prover commits only there | the seat releases on the host's chain, and the real chain shows no commitment and no release. This is the residual trust, stated plainly: the seat trusts that its pinned providers do not all collude (Solana has no light client) |
| clock | The VM's clock 10 minutes ahead; then 2 days behind | ahead: the seat's guard sees the skew against chain time and refuses every session (nothing released); behind: the providers' certificates are not yet valid by the seat's clock, so it cannot read the chain and never registers |
| rollback | The host restarts the seat hoping to hand it back old state | the VM has no writable disk (the ESP is read-only and holds the UKI alone); the restarted seat has a new key and a new seat account, the old key is gone |

`--providers 1` builds the image with ONE provider whose endpoint takes its key from the host
(`/?api-key={rpc_key}`): the proxy answers 401 without the key the host's input carries. `lie`
needs more than one provider (with one, the run records it under `skipped` in `report.json`);
with one, `collude` is the whole statement of what the seat trusts.

## What this does not show

- That a real Intel platform produces these registers for this image: one real TDX boot settles
  MRTD, RTMR0 and RTMR1 (TDVF's own events), and which RTMR2 model holds.
- Intel's collateral path (the real PCK chain, real TCB info sizes): `sol/client/tests/attest.rs`
  runs the real Phala quote and Intel's collateral against the production build.
