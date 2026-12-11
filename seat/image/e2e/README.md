# The attested seat, end to end, with our own keys

No machine of ours can attest, and only real TDX hardware makes an Intel-signed quote. This harness
runs everything else for real: the seat image (the same UKI recipe, the same daemon code path), its
keys made inside the VM, its quote over its real measurement and keys, its registration in one
transaction on a local validator running the program, a real prover session against a real server,
the release, and a consumer program that accepts the answer by measurement. What is replaced, and
only that, is the platform: the quote is signed by `pqtlsn_attest::test_pki` (a throwaway PKI whose
root the program accepts only when built with `attest-test-root` for this one program id), and the
measurement registers come from the host.

    seat/image/e2e/launch.sh <scratch dir> [--cases all|setup|register,binding,main,measurement,lastleaf,retire,outside,cmdline,esp,debug,lie,mitm,collude,clock,rollback] [--skip-build] [--providers 1]

on an x86_64 Linux machine with KVM, qemu, OVMF (`/usr/share/OVMF/OVMF_CODE_4M.fd`), swtpm,
openssl 3.5+, python3, Agave 4.5 (`AGAVE=<dir with solana-test-validator>`, for 4,096-byte v1
transactions) and `cargo-build-sbf` (`CARGO_BUILD_SBF`). On persvati, from the Mac:

    ~/tools/pqtlsn/pqtlsn-remote persvati <lane> --mem 24G -- seat/image/e2e/launch.sh /home/ember/mdpool/pqtlsn/e2e-tdx

It writes `<dir>/transcript.log` (every step), `<dir>/report.json` (every case's observations),
`<dir>/logs/` (each command's output, each provider's calls) and `<dir>/vm/<name>/serial.log` (each
seat's console). Every process it starts has a PID file in `<dir>/pids` and is stopped by it; the run
itself is stopped by `<dir>.pid`.

## What it sets up

- **Keys**: a requester/admin, the program id, the consumer program id, the seat's owner, the seat's
  fee payer, a prover, a DREGG test mint (`SOL_PQTLSN_DREGG_MINT`), all `solana-keygen` files in
  `<dir>/keys`.
- **The program**, `cargo-build-sbf --features attest-test-root` with
  `PQTLSN_TEST_ROOT_PROGRAM=<program id>`, and the example consumer (`sol/consumer`), on a fresh
  `solana-test-validator` (RPC 38899; the consumer is upgradeable, the admin its authority).
- **Three RPC providers** (`rpc_proxy.py`): TLS-terminating JSON-RPC proxies on
  `rpc-a/b/c.pqtlsn.test` (ports 18443-18445; in the image's `/etc/hosts` they are the QEMU host,
  10.0.2.2), with certificates from a test CA made for the run. Each provider's behaviour is the
  host's to switch: honest, lying, intercepting (a certificate from a CA the seat does not pin),
  colluding, or down.
- **The TEST image**: `SEAT_VARIANT=test seat/image/build.sh` (the same recipe as the published
  image, plus the cargo feature `test-quote-device`, QEMU's fw_cfg module, and this run's
  configuration in the measured initrd: the program, the validator's genesis, the three provider
  names, the test CA as `chain.rpc_roots`). The published image's build refuses a binary that
  holds the test quote device.
- **The measurement**: `td_registers.py` emulates the registers a TD reports for this boot, from the
  image itself (`measure.py`): MRTD = SHA-384 of the OVMF code image; RTMR0 = an extend over the
  machine shape (`q35 smp=N mem=M`); RTMR1 = the OVMF PCR 4 model (the UKI's and kernel's
  Authenticode); RTMR2 = the systemd-stub PCR 11 model. The host passes them through fw_cfg
  (`opt/pqtlsn/test-td`); the seat's test device refuses them unless RTMR1 and RTMR2 equal the
  booted vTPM's PCR 4 and PCR 11, so the reported registers are those of the image that really booted.
  The measurement is version 2, as the program computes it (`pqtlsn_attest::binding::measurement`):
  `SHA-256("pqtlsn/measurement/v2" || MRTD || RTMR0 || RTMR1 || RTMR2 || RTMR3 || MRCONFIGID || MROWNERCONFIG ||
  TDATTRIBUTES || XFAM)`.
- **Host inputs**: the owner keypair, the fee payer and the endpoint hint, through fw_cfg
  (`opt/pqtlsn/host`). They are the only runtime inputs; see `crates/pqtlsn-cli/src/attested_seat.rs`
  for what an owner key lets the host do (close the seat, take its fees, set the endpoint hint) and
  what it does not (sign a release, read or replace the seat's keys).
- **Collateral**: `test_collateral` (an example of `pqtlsn-attest`) writes `test_pki`'s collateral as
  dcap-qvl JSON; `pqtlsn-sol tdx-collateral post --root test` posts it.

## The cases

| Case | What happens | Passes when (observed on-chain or on the console) |
|---|---|---|
| register | Collateral past its nextUpdate, then a revoked PCK, then an OutOfDate TCB level are posted in turn while the seat retries its registration; then good collateral | the program refuses each (its `attestation refused` log), no attestation account exists; then the seat's one transaction (CreateSeat + precompile + RegisterAttestedSeat) lands and the attestation names the seat's key, its link key hash and the harness's measurement |
| main | The consumer is set to any seat with this measurement; it asks, a prover claims and runs a real session (api.kraken.com) with the seat, commits; the seat releases from inside; the prover opens; the consumer takes the answer | prover exit 0, the seat's release transaction, the request FULFILLED, `consumer-use-attested` succeeds, the receipt verifies pinned to the seat's link key |
| binding | Straight after the registration (a quote registers only while the slot hash it binds is among the last 512), the host replays the registered quote, with its slot, for a seat of another Jorts key and the same link key | the program refuses: REPORTDATA is not that seat's binding; no attestation |
| measurement | The same image under another machine shape (4 vCPUs: RTMR0 differs) registers and serves | the consumer refuses the answer: `Custom(13)` (Measurement). Then a request names the first seat while the prover is sent to this VM (the host answering in a seat's place): the prover, which read the first seat's link key hash from its account, leaves at the hello and nothing is committed. Then a firmware roll and disclosure day by the consumer's authority (`consumer-set-attested`): the prover's key setting the policy is refused; the other shape's measurement added beside the published one, the refused answer is taken; dropped again, a fresh answer from the same seat is refused `Custom(13)` |
| lastleaf | A seat whose test platform gives it a budget of one release (`release_budget` in the host's test-td file; the feature is the test quote device's, which no published image has) serves one session; then a second request names it | the first request is released; the console shows `release_sent`, `last_release_signed`, then `stopped`, in that order, and the VM powers off; the second request's prover finds no seat and nothing is released for it |
| retire | A seat answers once (the answer is not taken); its instance is stopped; the owner sends `expire-seat`, then `close-seat` (needs `main`: the consumer) | the seat account is a 40-byte tombstone; the attestation account stays; the consumer then takes the old answer (it is attested by its release, whatever became of the seat) |
| outside | The host gives the seat the owner's address, not its keypair; the operator runs the `pqtlsn-sol register-attested-seat --create` command the seat prints, with the quote from the console, from outside; the test platform shortens the 12-hourly refresh to 60 s | the first registration is the owner's, from outside; the next is a renewal the seat's fee payer alone signed, and the record's quote slot moved forward |
| cmdline | The host starts the UKI with another command line (the image's own with `mitigations=off`; QEMU `-kernel`/`-append`, as a boot option's load options) | systemd-stub measures it (PCR 12 is not zero; in a TD: RTMR2), and the measurement the seat quotes, if any, is not the published one |
| esp | The host adds credential files beside the UKI on the ESP | the same |
| debug | The host launches a debug TD (TDATTRIBUTES bit 0) | the program refuses the quote: the seat never registers |
| lie | One provider forges the request's commitment once it is committed | endpoints disagree: no release transaction, the request stays COMMITTED |
| mitm | Once the request is committed the host intercepts every provider with a certificate under another CA | TLS fails inside the TD: nothing released |
| collude | The host owns every provider and runs its own validator with the same program, seat and request; the prover commits only there | the seat releases on the host's chain, and the real chain shows no commitment and no release. This is the residual trust, stated plainly: the seat trusts that its pinned providers do not all collude (Solana has no light client) |
| clock | The VM's clock 10 minutes ahead; then 2 days behind | ahead: the seat's guard sees the skew against chain time and refuses every session (nothing released); behind: the providers' certificates are not yet valid by the seat's clock, so it cannot read the chain and never registers |
| rollback | The host restarts the seat hoping to hand it back old state | the VM has no writable disk (the ESP is read-only and holds the UKI alone); the restarted seat has a new key and a new seat account, the old key is gone |

`--providers 1` builds the image with ONE provider whose endpoint takes its key from the host
(`/?api-key={rpc_key}`): the proxy answers 401 without the key the host's input carries. `lie`
needs more than one provider; with one, `collude` is the whole statement of what the seat trusts.

## What this does not show

- That a real Intel platform produces these registers for this image: one real TDX boot settles
  MRTD, RTMR0 and RTMR1 (TDVF's own events), and which RTMR2 model holds.
- Intel's collateral path (the real PCK chain, real TCB info sizes): `sol/client/tests/attest.rs`
  runs the real Phala quote and Intel's collateral against the production build.
