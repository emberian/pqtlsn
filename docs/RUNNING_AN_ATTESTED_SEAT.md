# Running an attested seat

From "I have an Intel TDX VM" to "my seat is registered and serving". An attested seat is a seat whose keys were made
inside a measured trust domain: a consumer program can accept it by **what it runs** (its measurement) instead of
by **who it is** (its key). It is an option a consumer chooses, never the default. Read [`DESIGN.md`](DESIGN.md) §11
first; the plain seat is [`RUNNING_A_SEAT.md`](RUNNING_A_SEAT.md).

## What you need

- A TDX confidential VM you can boot from your own image. Google Cloud is the one we describe (prices below).
- A Solana key that will own the seat, with a little SOL (rent for the seat and its attestation account, fees).
- The published seat image `seat.efi` and its release manifest, or this repository to rebuild it
  (`seat/image/README.md`): a reproducible build, so you can check that the file you boot is the one whose
  measurement consumers list.

## What the seat does when it boots

The image is one file (a UKI: kernel, initrd, command line). It runs `pqtlsn notary-daemon` with the configuration
baked into its initrd (`seat/image/deployments/<name>/seat.json`), `"identity": {"ephemeral": true}`. Inside the
trust domain the daemon:

1. draws fresh seeds for its ML-DSA-87 link key and its Jorts signing key from the CPU's generator. Nothing is
   written to disk: the Jorts leaf journal is on a tmpfs in guest memory, for this boot only;
2. takes from the host the four things below ("What the host gives");
3. reads the chain itself, over TLS to the RPC provider named in its image, under the roots its image pins
   (`chain.rpc_roots`, DER files in the measured initrd: required, never the general web roots), and checks that
   the provider serves the cluster whose genesis hash the image pins. It also bounds its clock by the chain's: every
   30 s it reads the Clock sysvar and refuses every session while its own clock is more than 120 s off;
4. asks the TD for a quote whose `REPORTDATA` binds the program, the genesis, its Jorts key, its link key and the
   hash of a slot a few seconds old (`pqtlsn_attest::binding::report_data`, through Linux's configfs-tsm);
5. is registered in **one transaction**: `CreateSeat`, the secp256r1 precompile instruction carrying the quote's
   three P-256 signatures, and `RegisterAttestedSeat`, signed by the owner key. `CreateSeat` carries the hash of
   the seat's link key, and the program registers only a quote that binds that same link key. The program takes a
   quote only while its slot hash is among the cluster's last 512 (about 3.4 minutes), and an attestation lapses
   two days after its registration, so the seat registers a fresh quote every 12 hours. An attested seat lands a
   release only while a registration of it counts (the seat account's `ATTESTED_UNTIL`);
6. prints the quote, the firmware's event log, the seat address, the measurement and each registration on the
   serial console;
7. serves, and posts its own releases from inside. Its key signs 1,023 releases and is never rotated: a session is
   admitted only while a release is left for it and for every session already admitted, and when the last is signed
   the seat admits nothing more, finishes the releases in flight, and powers off.

The first line it prints, `chain_view`, says what its image pins: the program, the genesis, the RPC hosts, the
SHA-256 of each pinned root, and in words what its view of the chain rests on.

### What the host gives

Everything else the seat runs or reads is in the measured image. What is **not** measured is the host's to choose,
and it is exactly this: one JSON object, read once at boot from the instance's metadata attribute `pqtlsn-host`
(Google Cloud) or QEMU's fw_cfg item `opt/pqtlsn/host`,

    {"owner": [64 bytes] | "<address>", "payer": [64 bytes], "rpc_key": "…", "endpoint": "host:port"}

Any other field is refused, so no configuration rides in beside them.

| Input | A host that substitutes it can | Needed for the seat's safety? |
|---|---|---|
| `owner`: the owner's keypair, or its address alone | make another key the seat's owner: that key receives the seat's fees and may close or expire the seat, which stops its releases and leaves the answers it gave attested | no: a consumer accepts an answer by its seat's measurement and attested key, never by its owner |
| `payer`: a keypair that pays transaction fees | pay from another account, or from an empty one: releases do not land (liveness) | no |
| `rpc_key`: the RPC provider's API key, put where an endpoint in the image says `{rpc_key}` | use another account at the **same** provider (the host name and the roots are in the image; the key is letters, digits, `-` and `_`, in the path or query only), or a refused one: the seat reads nothing (liveness) | no |
| `endpoint`: the `host:port` hint in the attestation account | advertise another address; whoever answers there must still hold the attested link key | no |

Also the host's, as for any VM: the DHCP lease and DNS answers (they choose where a connection goes; TLS decides who
is believed), every packet, the schedule, and the clock up to the 120 s the chain bounds it to. The vTPM's PCRs and
the event log are read only to be printed.

**The RPC key is in no image and no log.** The published image holds `{rpc_key}`; the daemon refuses a configuration
with a key written into an endpoint, and `seat/image/build.sh` runs that check with the binary it puts in the image.
The console names RPC hosts, never an endpoint's path.

**The owner key.** With the keypair in the seat, the seat registers and re-registers itself; the keypair is then in
your cloud project's instance metadata, readable by Google and by anyone with read access to the project. Make it a
key for this seat alone that holds nothing else: all it can do is collect this seat's fees, close or expire this seat,
and change its endpoint hint. It cannot rotate the seat's key, make the seat's attestation name another TD, or undo
the attestation of an answer the seat released. With the address alone the keypair stays on your own machine: at first boot the seat
prints its quote with the `pqtlsn-sol register-attested-seat` command for it, a new quote every 150 s until the
attestation shows on chain, and you run that command within 150 s of the quote it names (a quote registers only
while its slot hash is recent). That is the only time the owner signs: the program takes a renewal from any signer
when the fresh quote gives what the record already holds (the same measurement, platform, link key, root and
endpoint), so the seat renews every 12 hours with its fee payer alone.

## The steps

1. **Collateral.** The program checks the quote against Intel's collateral already posted on-chain: the PCK CA and
   TCB Signing certificates, the root and PCK CRLs, the TCB info for your platform's FMSPC and the TD QE identity.
   Anyone may post them, with nobody's permission, because every byte is Intel-signed and checked on-chain, and a
   held item is replaced only by a strictly newer one. If yours is missing or old:

       pqtlsn-sol tdx-collateral fetch --quote quote.bin --out collateral.json   # from Intel's PCS
       pqtlsn-sol tdx-collateral post  --collateral collateral.json --keypair payer.json

   Most items fit one transaction, verified by the secp256r1 precompile. One that does not (Intel's TCB info for
   the platform of our sample quote was 5,524 B on 2026-12-10, more than a 4,096 B transaction carries) is
   uploaded to a buffer and its signature checked by the program in software, a slice per transaction: for that
   TCB info 14 transactions and about 10.6M CU, at most about 1M CU in one. Posting all six items for that platform
   took 19 transactions. `post` picks the path by size.
   `tdx-collateral keep` does both on a schedule for a list of FMSPCs. Seat operators should run it; so does our
   sentry; so may any consumer that cares how fresh the collateral is.
2. **Boot** the image on the TDX VM (Google Cloud below). Watch the serial console.
3. **Check** your seat from anywhere:

       pqtlsn seat-attestation show --rpc https://… --program <program> --seat <address>
       pqtlsn seat-attestation verify --quote quote.bin --collateral collateral.json \
           --program <program> --genesis <genesis> --pk <jorts key hex> --link-key-hash <hex>

   `show` reads the seat and attestation accounts and says whether the seat is attested now (`attested_seat`, the
   check of whoever chooses a seat to ask); `verify` checks
   the quote off-chain with the same checker the program uses (`pqtlsn-attest`).
4. **Serve.** Requesters find attested seats with no registry: `getProgramAccounts(program, memcmp 0 = "PQSLATT3",
   memcmp 88 = <measurement>)` (`pqtlsn_sol_wire::attest::attestation`: 512 bytes, the measurement at 88). Each attestation names its seat, its `host:port` hint (not attested) and the hash of
   its link key (attested): whoever answers at the hint proves itself with that key.
- **A reboot is a new key, and so a new seat.** Register again; the old seat expires. A TEE seat never rotates its
  key (the program refuses a rotation of an attested seat): after its 1,023 releases it stops, and you boot a new
  one. The answers the old seat released stay attested.

### Google Cloud

TDX machine types: `c3-standard-*` and `c4-standard-*` (not `c4-highcpu-*`: Google refuses a TDX VM on it). The
cheapest is **`c4-standard-2`** (2 vCPUs, 7 GB); `c3-standard-4` is the smallest C3. A TDX VM needs an NVMe boot disk
and no live migration (`--maintenance-policy TERMINATE`). Zones run out: on 2026-12-10 between 23:25 and 23:52 UTC a
`c4-standard-2` TDX VM could be created in us-central1-b, us-east4-c, europe-west4-a, europe-west4-b,
asia-southeast1-a and asia-southeast1-b, and not in us-central1-a/-c/-f, us-east1-b/-c/-d or us-east4-a/-b (resource
pool exhausted); `c3-standard-4` in us-central1-a and -b. Pick the shape first: it is part of the measurement.

    SEAT_DEPLOYMENT=<name> seat/image/build.sh                 # seat/image/target/out/<name>/seat.efi + measure.json
    seat/image/mkdisk.py seat/image/target/out/<name>/seat.efi disk.raw --gpt-only gpt.bin
    tar --format=oldgnu -Sczf disk.tar.gz disk.raw
    gcloud storage cp disk.tar.gz gs://<bucket>/
    gcloud compute images create pqtlsn-seat --source-uri gs://<bucket>/disk.tar.gz \
        --guest-os-features UEFI_COMPATIBLE,TDX_CAPABLE,GVNIC
    gcloud compute instances create seat --zone us-central1-b --machine-type c4-standard-2 \
        --confidential-compute-type TDX --maintenance-policy TERMINATE --image pqtlsn-seat \
        --boot-disk-type hyperdisk-balanced --boot-disk-size 4GB --network-interface nic-type=GVNIC
    gcloud compute instances get-serial-port-output seat --zone us-central1-b > boot.log

`mkdisk.py` writes the disk the measurements below booted: one 4 GiB disk, a fixed GPT (fixed GUIDs and
geometry), an EFI system partition holding only `\EFI\BOOT\BOOTX64.EFI`. The GPT is measured (RTMR1), so make the
disk with it, not with another partitioner. Create the instance **from the image, with that one disk**: a VM that
booted something else first keeps that system's UEFI boot entries in its NVRAM, and they are measured (RTMR0; one
of our runs did exactly that and reported another RTMR0 and RTMR1). Boot nothing else on that disk: anything beside
the UKI (a boot option with its own command line, add-ons) is measured too, so the seat no longer matches. A host
can stop a seat from attesting; it cannot make other code attest as this one.

## The measurement

`MEASUREMENT = SHA-256("pqtlsn/measurement/v2" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2 ‖ RTMR3 ‖ MRCONFIGID ‖ MROWNERCONFIG ‖
TDATTRIBUTES ‖ XFAM)` (version 2, `pqtlsn_attest::binding::measurement`), stored in the attestation account. RTMR3,
MRCONFIGID, MROWNERCONFIG, TDATTRIBUTES and XFAM are the host's and the firmware's settings, the same for every boot of
one platform; they are in the measurement so that no setting of them goes unpinned. What each register holds
was settled on real hardware (next section), from the TD's own event log, which the seat prints at boot (the
`event_log` line, the ACPI CCEL log; `seat/image/eventlog.py log boot.log --quote quote.bin` replays it into the
registers and compares them with the quote):

| Register | Holds | Depends on | Known from |
|---|---|---|---|
| MRTD | the TD firmware (Google's TDVF build) | the host's firmware build: **two builds were live on 2026-12-10**, and Google changes it without notice | a real boot only |
| RTMR0 | the firmware's configuration, the Secure Boot variables (PK, KEK, db, dbx), the ACPI tables, the UEFI boot variables | the machine type (ACPI: vCPUs, memory) and the firmware build; **not** the zone, nor the image | a real boot only |
| RTMR1 | "Calling EFI Application", the GPT of the boot disk, the UKI's and the kernel's Authenticode, ExitBootServices | the disk (`mkdisk.py`) and the image | `eventlog.py rtmr1`, from the image and any one reference log |
| RTMR2 | systemd-stub's measurements of the UKI's sections (`.linux`, `.cmdline`, `.initrd`, `.uname`, `.sbat`) | the image only | `measure.py` ("TD with vTPM" model) |
| RTMR3, MRCONFIGID, MROWNERCONFIG, TDATTRIBUTES, XFAM | what runs after boot may extend (the seat extends nothing), and the host's launch settings (a debug TD is a TDATTRIBUTES bit; XFAM follows the processors) | the platform | a real boot only |

So a consumer pins a **list**: one measurement per (firmware build, machine type) for each image. The image's part is
computed from the file; the platform's part (MRTD, RTMR0) is published from real boots, with the quote and the
event log as evidence (`seat/image/gcp-2026-12-10/`). `eventlog.py predict <reference quote> <reference log> gpt.bin
measure.json` prints the measurement a new image will report on the platform of a reference boot, so a new release's
list is computed without booting it; one boot of the release then confirms it.

**When Google rolls its firmware** (a new MRTD and RTMR0), seats booted on the new build report a measurement no
consumer lists yet. The order that keeps seats serving: boot one seat on the new build, publish its quote and event
log and the new list entry, consumers add the entry, and only then do operators reboot their seats (a running seat
keeps its attestation; only a reboot measures again). A consumer that pins only today's entry stops accepting new
seats on the day of a roll, never accepts a wrong one.

## What the operator can and cannot do

| The host (you, or your cloud) can | It cannot |
|---|---|
| stop, starve, delay or cut the seat; refuse it network; skew its clock by up to 120 s | read or change the seat's keys or memory (TDX), short of the physical attacks below |
| hand it an old disk or journal | do anything with it: there is nothing on disk, and a key never outlives the boot that made it |
| intercept its RPC traffic | be believed without a certificate for the provider's name under the roots pinned in the image |
| close the seat, collect its fees, change its endpoint hint (the owner key) | make the seat sign for anything else, or move its attestation to another key |
| boot other code, another command line, extra files on the ESP, a debug TD, another machine type | make any of them attest as this image: each reports another measurement or is refused (`seat/image/e2e`, cases `cmdline`, `esp`, `debug`, `measurement`) |

### The seat's view of the chain

The seat reads the chain from the one RPC provider its image names; the public mainnet seat names Helius
(`mainnet.helius-rpc.com`), under Let's Encrypt's two ISRG roots, so a host on its network path is believed only with
a certificate for that name from those roots. If the provider changes certificate authority, the seat can no longer
read the chain and stops serving until a new image (a new measurement) pins the new roots.

## The operator's procedures

Rehearse each on `seat/image/e2e` (QEMU, the test root) before doing it on a cloud.

### First boot and registration

1. Build the image from the release commit and check it against `seat/image/RELEASES.json` ("Rebuild the image and
   compare"). Make the disk with `seat/image/mkdisk.py` (its partition table is measured) and import it (Google
   Cloud, above).
2. Make two keys for this seat alone: the owner (`solana-keygen new`) and the fee payer. Fund the payer for the
   registration (rent for the seat, its key record and the attestation account, about 0.003 SOL at mainnet's rent
   on 2026-12-10, plus fees) and for a 5,000-lamport fee per release, plus the priority fee the image sets.
3. Post collateral for your platform if it is missing or old (next procedure).
4. Create the instance with the machine type the measurement names and the metadata attribute `pqtlsn-host` holding
   the JSON above. Read the serial console: `chain_view`, `keys`, `host_input` (it shows addresses and whether a key
   was given, never a key), `clock`, `quote`, `event_log`, `seat`, `registered`.
5. Check from another machine: `pqtlsn seat-attestation show --rpc … --program … --seat …`, and that the
   measurement on the `quote` line is on the published list. If it is not, the cloud's firmware has changed: do "a
   firmware roll" before anything else.
6. `register_refused` repeats every 20 s with the program's reason until the cause is fixed (collateral missing or
   older than the program accepts; a TCB status worse than accepted; a payer without funds).

### Collateral: who posts it, how often, what it costs, what a lapse looks like

- **Who.** Anyone: every byte is Intel-signed and checked by the program, and an item is replaced only by a newer
  one. In practice the operator of each seat, for its own platform (its FMSPC), because a seat whose collateral
  lapses cannot renew and then releases nothing. Run `pqtlsn-sol tdx-collateral keep` on a machine that is **not** the seat (the seat
  has no Intel endpoint pinned and fetches nothing).
- **How often.** At registration the program wants the TCB info, the QE identity and the PCK CRL issued within the
  last 7 days, and the seat registers every 12 hours, so post at least every few days; daily leaves margin. Intel's
  service signs a fresh TCB info on each request.
- **What it costs.** For the platform of our real quotes (FMSPC `00806f050000`, TCB info 7,798 bytes) one full round
  is some 20 transactions, most of them slices of the TCB info's signature check, about 10 million compute units in
  all; at 5,000 lamports a signature that is on the order of 0.0001 SOL a round. Rent is paid once per item. This
  has been measured in LiteSVM, not yet on a live cluster.
- **When it lapses.** The seat's next registration is refused (`register_refused`, with the program's reason); two
  days after its last good registration the attestation lapses: `attested_seat()` no longer returns the seat, so
  whoever chooses a seat passes it by, and the program refuses its releases (a request that waits for one expires
  with the seat silent and unpaid). From an hour plus twice `chain.timeout_s` before that, the seat admits no
  session, and it admits again once a registration lands: collateral posted, renewal retried every 20 s. The
  answers it released before the lapse stay attested, taken or not.
- **A renewal never makes the record worse.** The program takes a renewal only from the TD the record names, and
  only with an appraisal no worse than the record's (a status no higher, a TCB date and an evaluation number no
  lower). If Intel comes to rate the platform worse while still accepting it, the running seat cannot renew: its
  registration lapses, and you boot a new seat, whose own record says the new rating.

### A firmware roll by the cloud

Google changes the TD firmware without notice. MRTD names the firmware build and RTMR0 the machine type under it, so
a roll gives every seat that **boots** afterwards a measurement no consumer lists. On 2026-12-10 two builds were live
at once for one machine type, in different zones. A running seat keeps its registers; but TDX VMs cannot be
live-migrated, so host maintenance stops and restarts the instance, and a restart is a new boot, a new key, a new
seat, and possibly the new firmware.

- **One fixed machine type and zone per seat**, named in each list entry: `<deployment>/<machine type>/<first 8
  hex digits of MRTD>`. Do not resize; another shape is another measurement.
- **Watch.** Weekly, and before any restart you plan, boot a second instance of the same image, machine type and
  zone for a few minutes with a throwaway owner key and read its `quote` line. If its measurement is listed, nothing
  has changed.
- **If it is new**, publish before any production seat restarts: add an entry to `seat/image/RELEASES.json` with
  the registers, and beside it the evidence: the quote, the event log (`eventlog.py log serial.log --quote
  quote.bin` must replay to the quote's RTMR0..2), and Google's signed launch endorsement for the MRTD
  (`https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm/tdx/<MRTD hex>.binarypb`, verified with Google's
  `gce-tcb-verifier` under `GCE-cc-tcb-root_1.crt`), which shows the MRTD is a firmware Google built, for that RAM
  size. An MRTD with no endorsement is not added.
- **Consumers add the entry** to their own list (a transaction by each consumer's authority; nobody can do it for
  them; for the example consumer, `pqtlsn-sol consumer-set-attested` with the old and the new measurement in
  `--measurements` and every other flag given again: it replaces the whole policy, and a flag left out takes its
  default). Until a consumer has, it does not accept seats on the new firmware: they go unused, never wrongly accepted.
- **An unplanned restart onto unlisted firmware** therefore takes the public seat out of use for each consumer until
  that consumer adds the entry. Publish the entry the same day; say on the page that the seat is waiting.

### Disclosure day

When a break of TDX, of this image, or of a firmware build becomes public, **nobody can halt admission**: the
program has no registry and no key that removes a measurement, by design. The lever is each consumer's own list.

- **A consumer** drops the affected measurements from its list, or raises its floor: require `UpToDate`, a later
  least TCB date or evaluation number (once Intel has published the fixed level), the advisory's number refused.
  It is one transaction by the consumer's authority (for the example consumer, `pqtlsn-sol
  consumer-set-attested` with `--measurements`, `--up-to-date-only`, `--min-tcb-date`, `--min-tcb-eval`,
  `--refuse-advisories`; the whole policy is replaced, so give every flag again). The list and the floors judge the
  answers a seat already released as well as new ones: they are the only thing that refuses a past answer. A
  consumer that cannot move quickly should not accept seats by measurement alone.
- **We** mark the entries `withdrawn` in `seat/image/RELEASES.json` with the date and the reason, publish a
  security advisory on the repository, and put the same sentence at the top of the page (`sol/prove/`). Those three
  places are where a consumer looks. We expire our own seat (`pqtlsn-sol expire-seat`), which stops it from
  releasing anything more; other operators' seats under the same measurement are theirs to stop. Expiring a seat
  does not un-accept the answers it already released: an answer is attested by its release, and afterwards only
  a consumer's own list and floors refuse it.
- **An attestation lapses by itself two days after its last registration**, and a registration needs collateral at
  most 7 days old, so once Intel's collateral names the fix and it is posted, seats on unfixed platforms stop
  registering without anyone acting, and two days later release nothing. Between the disclosure and Intel's
  collateral, and for every answer released before the lapse, only consumers' lists act.

### Retiring a seat

Stop the instance: its keys are gone with its memory, and nothing can sign as that seat again. Then, with the owner
key, `pqtlsn-sol expire-seat` (if it should end before its expiry slot) and `pqtlsn-sol close-seat`. Retiring a
seat does not touch the answers it gave: a consumer that accepts by measurement reads the request and the seat's
attestation account, which stays, and takes them as before. Closing returns
the seat account's rent above a 40-byte tombstone. What stays for good: the tombstone, the key record (it is what
stops a key from ever being registered twice) and the attestation account, which has no close instruction: about
2.43 million lamports per retired seat at mainnet's rent on 2026-12-10 (tombstone 432,600, key record 350,200,
attestation 1,648,000). Delete the instance, its disk and the
`pqtlsn-host` metadata, and stop funding the payer.

## Rebuild the image and compare

No cloud account is needed to check that a published image is this source:

    git clone https://github.com/emberian/pqtlsn && cd pqtlsn
    seat/image/verify.sh <deployment> <commit>

on any x86_64 Linux machine with `git`, `python3`, `curl`, `ar`, `tar`, `xz` and `rustup`. It builds the image from
that commit's export and nothing else (`build.sh`), and compares `seat.efi`'s SHA-256 and the image's own registers
with the entry of `seat/image/RELEASES.json` for that deployment and commit. `RELEASES.json` is the history: every
released image with its commit, its `seat.efi` hash, RTMR1 and RTMR2 (which the image and its disk determine), and
one entry per (machine type, firmware build) with MRTD, RTMR0, the measurement, the date first seen, and the files
of evidence. What a rebuild cannot give is MRTD and RTMR0: they are Google's firmware and its description of the
machine. For those the evidence is the Intel-signed quote, the event log that replays to it, and Google's launch
endorsement.

## What it costs, and what it earns (2026-12-10)

| | Hourly | Month (730 h) |
|---|---|---|
| GCP `c3-standard-4` TDX, on demand: $0.2016 + TDX surcharge 4 × $0.0033982 + 16 × $0.0004555 | $0.2225 | ≈ $162 |
| GCP `c3-standard-4` TDX, Spot: $0.0714 + 4 × $0.001155 + 16 × $0.0001549 (a preemption is a new key, so a new seat) | $0.0785 | ≈ $57 |
| GCP `c4-standard-2` TDX, on demand, us-central1 / us-east4 ($0.1017 europe-west4, $0.1195 asia-southeast1); the pricing page names a TDX surcharge for C3 only, so read the first bill | $0.0969 | ≈ $71 |
| GCP `c4-standard-2`, 1-year / 3-year commitment, us-central1 | $0.0610 / $0.0436 | ≈ $45 / $32 |
| GCP `c4-standard-2`, Spot, us-central1 (a preemption is a new seat) | $0.0580 | ≈ $42 |

Sources: [Confidential VM pricing](https://cloud.google.com/confidential-computing/confidential-vm/pricing) (TDX
surcharge, "applies to Intel TDX VM instances on the C3 machine series"); base prices from the third-party mirror
[gcloud-compute.com](https://gcloud-compute.com/c3-standard-4.html) ([c4-standard-2](https://gcloud-compute.com/c4-standard-2.html)),
updated 2026-12-06. Add a 10 GB balanced boot disk (about $1/month) and egress.

On Solana: the seat, its key record and the attestation account cost rent, of which closing the seat returns only
the seat account's above a tombstone ("Retiring a seat"); each release and settlement costs a transaction fee. Posting collateral costs rent for the held items
(once per item; replacements reuse the account) and fees.

**Earnings.** The seat fee of each request it releases (but a NO_ANSWER of a request without the response check,
whose seat fee goes back to the requester; DESIGN.md §4), paid at `Settle` to the owner's DREGG account (DESIGN.md
§4, "Outcomes and fees"; you set the least fee you work for, `chain.min_seat_fee`). How many requests a seat gets depends on how many
consumers accept it, which nothing yet measures. On devnet the token is a test token and earns nothing.

## What is checked, and what is not

**What the program checks when a seat registers** (`sol/program/src/attest.rs`, `crates/pqtlsn-attest`): Intel's
ECDSA signatures over the PCK certificate, the quoting enclave's report and the TD report, the first under a PCK CA
certificate itself checked under Intel's root key, which is a constant of the program; that neither certificate is
on Intel's revocation lists as posted; the quoting enclave against Intel's QE identity; the platform's and the TDX
module's TCB level against Intel's TCB info, with the status and its date recorded; that the TD is not a debug TD;
that the quote binds this program, this cluster, this seat's key, its link key and a slot hash the cluster still
holds; that the collateral is recent. It records the measurement; it does not judge it.

**What a consumer program checks when it accepts an answer** (`sol/consumer/src/attested.rs`,
`pqtlsn_sol_wire::attest::attested_answer`): that the request was released, that the attestation account is the
record of the request's seat, made under Intel's root, and its own policy: the measurements it lists, the TCB status
and least TCB date it wants. It reads no seat account and no clock, because the program already made sure of the
rest when the release landed: a seat is attested only if it never rotated and never released before, an attested
seat never rotates, it releases only while a registration of it counts, and nobody, its owner included, makes its
record name another TD. So the answer was signed by the key the record names, at most two days after a fresh quote
of that TD was checked, and that stays true whatever becomes of the seat. Someone choosing a seat to ask checks
instead that it is attested now (`attested_seat`).

**What nobody checks on-chain:** that the measured image is right; where the machine is or who can touch it; that
the RPC provider tells the seat the truth; that Intel's keys, firmware and judgement are sound.

So an accepted answer says: *Intel said, at most two days before this answer was released, that a platform it
considered current ran this measured image, which made the key that signed the release.* It is a fact about the
release, so it does not expire and the seat's owner cannot take it back. Read these beside it:

- **Admission is classical.** It rests on Intel's ECDSA P-256 signatures. P-256 is not post-quantum, and it is below
  what the NSA accepts for its own systems (its CNSA suite never included P-256, and CNSA 2.0 retires ECDSA
  altogether in favour of ML-DSA). Whoever can forge those signatures can register a seat that runs anything.
  Everything a seat signs **after** admission is post-quantum: its link transcripts and statements under ML-DSA-87,
  its releases under Jorts, a hash-based signature. A forged admission is not a forged release by an honest seat;
  it is a dishonest seat.
- **Physical access forges quotes.** Memory-bus interposers (BadRAM, Battering RAM, WireTap, TEE.fail, 2024 to
  2025) broke TDX and SEV-SNP memory protection and extracted attestation keys with hardware costing under a
  thousand dollars; a quote made with an extracted key verifies as `UpToDate`. Intel treats this as out of scope.
  Attestation says what runs, not where or in whose hands. **A consumer should pin where a seat runs** as well as
  what it runs: accept only measurements whose MRTD is a cloud's endorsed firmware (the list says which), and know
  that this still trusts the cloud's staff and the cloud's word that the machine is theirs. Anyone with a TDX
  machine on a bench and an interposer can be "a seat running this image" that signs what it likes. The program
  cannot tell, and this design has no registry that could.
- **For a seat accepted by measurement alone, the TEE is the whole answer to whether that seat leaks or withholds
  its share.** The MPC protocol protects the prover's secrets from the seat and the transcript's truth from the
  prover; it does not make a seat honest. A named seat answers with its operator's name. A seat accepted only for
  its measurement answers with TDX, the image, the cloud, and nothing else. This is an option a consumer chooses,
  stronger than one operator's word and weaker than cryptographic soundness.
- **You trust Intel**, who signs every link and judges every TCB status, and **the cloud's firmware** (MRTD), which
  measures everything after it. Intel's default TCB data can trail its newest by a year.
- **Side channels.** Page-fault, interrupt and timing channels against non-constant-time code remain the host's to
  try.
- **The seat takes its view of the chain from its RPC provider** (above); a dishonest provider is outside what this
  design defends against.
- **Freshness is bounded, not guaranteed.** A registration proves a quote made within minutes of it; a seat
  releases for two days on one registration; collateral may be 7 days old. A revocation Intel published and nobody
  posted is not seen until the older collateral ages out. And an answer released before a break was known stays
  attested afterwards: a consumer's list and floors are what refuse it.
- **A measurement pins bugs as faithfully as code**, and names configuration as well as code. It means something
  only because others can rebuild the image to the same hash ("Rebuild the image and compare").
- **It does not make one operator into many.** Two attested seats in one cloud account are one cloud account, and
  every TDX seat anywhere shares one vendor.
- **The program is upgradeable by its author** on mainnet, and an upgrade can change every check described here.

### One running copy

A Jorts key signs each of its leaves once. Two running copies of one seat would share its key and its leaf journal,
and could sign two releases under one leaf. What keeps a seat to one copy:

- Its keys and journal live only in the TD's private memory, which the TDX module encrypts and integrity-protects
  with keys no software outside the TD holds; its CPU state is in control structures only the module reads (Intel,
  *TDX Module Base Architecture Specification* 348549-006, April 2025, §2.5).
- The only way the TDX module copies a running TD's state into another TD is migration (`TDH.EXPORT.*`,
  `TDH.IMPORT.*`), for a TD created with `ATTRIBUTES.MIGRATABLE` set, and even then its commitment protocol keeps
  the source and the destination from both running (Intel, *TDX Module Architecture Specification: TD Migration*
  348550-003, November 2023, §2.5.6 and Table 2.2). The checker refuses a quote whose TD attributes set `MIGRATABLE`
  (`crates/pqtlsn-attest/src/verify.rs`, `td_attributes`; test `td_attribute_bits`), so a registered seat is a TD
  its module will not export.
- Google Cloud offers no live migration on its TDX machine types and refuses to suspend a Confidential VM
  (`UNSUPPORTED_OPERATION`): [supported configurations](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/supported-configurations),
  [suspend and resume](https://docs.cloud.google.com/compute/docs/troubleshooting/troubleshooting-suspend-resume).
  Disk snapshots and machine images hold no memory, and the seat keeps nothing on disk.

What this rests on, then, is the TDX module and the CPU. TDX's memory integrity has no freshness, so an attacker on the
memory bus could replay an old copy of the journal's memory (the interposers above), and a flaw in the TDX module
(whose version Intel's TCB info appraises) would undo the second point. If one copy fails, two releases can be signed
under one leaf: the program lets at most one land per leaf, and a release lands only with the masked share that opens
the request's commitment (DESIGN.md §7), but that leaf's one-time unforgeability is gone.

We do not call any of this trustless or permissionless. "Verified on-chain" means the first paragraph of this
section, and nothing in the third.

## AMD SEV-SNP and AWS Nitro seats: checked by readers, never by a program

A consumer program can accept only Intel TDX seats. SNP and Nitro sign with ECDSA P-384 (SNP: the report under the
chip's VCEK, the VCEK under AMD's ASK and ARK; Nitro: a COSE_Sign1 under a leaf certificate that AWS's chain of
about four certificates vouches for). Solana has no P-384 precompile, and P-384 in a program is far past the budget:
one field multiplication of the RustCrypto `p384` 0.13 crate built for SBF costs 5,275 CU (measured in LiteSVM
0.18.3, `cargo-build-sbf` 4.0.0, `--arch v3`); one signature verification is about 8,200 field multiplications
(384 doublings and about 220 additions in projective coordinates, two inversions), about 43 million CU, some 31 times
the 1.4 million CU a whole transaction may use. A Nitro document needs five such verifications.

So the owner stores the document where anyone can fetch it and writes a record of it on-chain:

    POST_ATTEST_DOC (tag 43)   [owner s w, seat, record w, system]
    record PDA [b"attest-doc", seat], magic PQSLDOC1, 283 bytes:
      seat, platform (2 = SNP, 3 = Nitro), the seat's Jorts key (copied by the program),
      link key hash, SHA-256 of the document, slot, URI (up to 128 bytes)

Only the seat's owner writes it, and only while the seat is live. The program checks nothing in the document: the
record is the owner's claim. It is a separate account type, so `attested_answer` and `attested_seat` never read it,
and a rotation of the seat's key ends it (the record names the old key). A reader checks it:

    pqtlsn seat-attestation verify --platform snp|nitro --rpc <E1,E2> --program <P> --seat <S> \
        --measurement <hex> [--pcr 0:<hex>] [--snp-min-tcb bl:tee:snp:ucode] [--amd-crl crl.der] [--doc F]

It reads the seat and the record at `finalized` through agreeing endpoints, fetches the document (or takes `--doc`;
pqtlsn's own TLS client offers only post-quantum key exchange, so a host without it needs `--doc`, and the on-chain
digest is what makes either trustworthy), refuses it unless its SHA-256 is the record's, then checks the vendor's
chain and signature (`crates/pqtlsn-tee-offchain`, from `tee-verify-core`); the binding (SNP `REPORT_DATA` and Nitro
`user_data` must be exactly the 64 bytes a TDX quote binds); the measurement against your pins (with no pin it
refuses); for SNP the TCB floor you give.

What a reader pins:
- **SNP:** `SHA-256(MEASUREMENT)` (or the raw 48-byte launch digest). It covers what the hypervisor loaded before
  launch: the firmware and the initial vCPU state. Under measured direct boot (owner-held EPYC, OVMF with the hashes
  table, QEMU `kernel-hashes=on`) it also names the kernel, initrd and command line, so the seat image. On GCP `n2d`
  SNP and on Azure the cloud boots its own firmware (or paravisor) and measures the rest into its virtual TPM; the
  launch digest then names only the cloud's firmware, and we have no verifier for the cloud's vTPM. **On those clouds
  an SNP document says nothing about the code serving as the seat.**
- **Nitro:** `SHA-256(PCR0 ‖ PCR1 ‖ PCR2)` (the enclave image, its kernel and bootstrap, its application), or any PCR
  by index.

What is trusted:
- **Nitro: AWS alone.** The Nitro hypervisor isolates the enclave and AWS's own CA signs its documents; no CPU vendor
  is involved, and AWS publishes no revocation list. A debug-mode enclave reports zero PCRs and is refused. The
  document's leaf certificate lives three hours and a reader refuses a document older than `--nitro-max-age-s`
  (default 3600), so a Nitro seat must post a fresh document at least hourly (the seat-side loop for that is not
  built).
- **SNP: AMD** (the VCEK chain to the ARK, and the TCB the VCEK certifies, against a floor you take from AMD's
  security bulletin; revocation only if you pass AMD's CRL), and whatever the launch digest names. AWS's SNP instances
  sign with a VLEK, which this verifier refuses. **An SNP document has no freshness**: the report binds no time, nonce
  or slot hash, so it shows that a measured platform signed this binding once, not that the seat holds its key now,
  and the record's slot (`record_slot`) is when the owner last wrote the record, which it may do again for the same
  document. The verifier says so in its output (`freshness`). Real freshness needs the seat to report over a recent
  slot hash as a TDX quote does, and the reader to refuse a document older than a bound; that is not built.

Neither has been checked with our binding on real hardware: the real vectors in `crates/pqtlsn-tee-offchain/tests`
are other people's (an Azure SNP report, refused at the binding; a debug Nitro enclave, refused as debug).

## The test attestation root

`--features attest-test-root` builds the program with a **test** root in place of Intel's. Its private key is in this
repository, so a seat it accepts proves the plumbing, never a TEE. Such a build serves attested seats at one program
id named when it was built, records the test root in every attestation it writes (`attestation.ROOT`), and every
consumer names the root it accepts (`attested_answer(..., &INTEL_ROOT)`), so its records can never be read as Intel's
(`sol/DEPLOY.md`). It is how the whole flow runs end to end without TDX hardware: `seat/image/e2e/`.

## Measured on real TDX hardware (Google Cloud, 2026-12-10)

A seat image built from this tree booted on Google Cloud TDX VMs, took real Intel-signed quotes through configfs-tsm
over its own keys, and printed its event log. The image: `seat/image/build.sh` (release variant) with
`rootfs/etc/pqtlsn-seat.json` set to devnet (program `6XuB9Bsd…d55u`, genesis `EtWTRABZ…rZBG`, endpoints
`api.devnet.solana.com` and `api.devnet.sonic.game`), `seat.efi` `d6a920bf20162fff4001e89b0f85cdc793bfc1577195451e2dff64d98d818344`
(its `measure.json` is in `seat/image/gcp-2026-12-10/`). It was a test of the platform, not a release: the
release's image differs (its configuration and daemon), so its list is computed with `eventlog.py predict` from the
evidence below and confirmed by its first boot.

| Machine type | Zones booted | MRTD | RTMR0 | Measurement of this image (version 2, from its quote) |
|---|---|---|---|---|
| c3-standard-4 | us-central1-a, us-central1-b | `f21e6b48…31e5d3` | `48ab35e1…2f9693` | `4ec337ff…e0d90d0` |
| c4-standard-2 | us-central1-b, europe-west4-a, asia-southeast1-a | `f21e6b48…31e5d3` | `f02b427b…30eea4` | `c126c725…4bd8eb8` |
| c4-standard-2 | us-east4-c, europe-west4-b | `8fd75eca…8912c5` (another TDVF build) | `d694f969…f1ed3b` | `3f64400d…56cd137` |

On these quotes RTMR3, MRCONFIGID and MROWNERCONFIG are zero; TDATTRIBUTES and XFAM are in the quote files.

Full values: the quotes and event logs in `seat/image/gcp-2026-12-10/`
(`eventlog.py log <file>.ccel --quote <file>.quote`). In every boot RTMR1 was `be43d874…7474cdc`, which
`eventlog.py rtmr1` predicts from `mkdisk.py`'s GPT and `measure.py`'s Authenticode digests, and RTMR2 was
`ae36cd0c…a5ce086`, `measure.py`'s "TD with vTPM" model (GCP's TDX VMs have a vTPM, so the kernel EFI stub's PCR 9
events go to the vTPM and not to RTMR2). A reset reported the same registers with new keys. The same shape gave the
same RTMR0 in different zones and regions; another shape or another firmware build gave another.

What was checked with those quotes:
- **Off-chain**, under Intel's real root (`pqtlsn seat-attestation verify`, collateral from Intel's PCS by
  `pqtlsn-sol tdx-collateral fetch`): the quote, the PCK chain, the QE, the TCB level (`UpToDate`, FMSPC
  `00806f050000`, TCB date 2025-08-13, evaluation 20) and the binding of the seat's keys.
- **On-chain**, on a local validator (Agave 4.5) running the production build (Intel's root only) at the devnet
  program id, with the seat account created for devnet's genesis (the program takes the genesis from the seat, so a
  devnet-bound quote checks there): `pqtlsn-sol register-attested-seat --create --collateral` first posted Intel's
  collateral fetched from PCS that hour (both CAs, both CRLs, the QE identity, and the 7,798-byte TCB info through
  the buffer: 3 writes and 12 verifying transactions, 10.66M CU), then registered in one 3,579-byte transaction at
  59,865 CU. The attestation account holds status `UpToDate`, FMSPC `00806f050000`, TCB date 2025-08-13, Intel's
  root, and the seat's key, link-key hash, measurement (`94da64a1…`, version 1, as the program then defined it) and quote digest exactly as the seat printed
  them. The same quote offered for another key was refused before any transaction (the binding).
- **The seat's own chain view inside the TD**: it read devnet over TLS (X25519MLKEM768) from inside, checked the
  genesis, and its clock guard saw 1 s of skew against chain time.

The cost of these runs: about 0.9 instance-hours, under one dollar. Nothing of them is left running.

## The first release on real TDX hardware (2026-12-11)

The release images of commit `cd508ea` (`seat/image/RELEASES.json`): `devnet` (one provider, `devnet.helius-rpc.com`,
ISRG Root X1 and X2 pinned, the key from the host), `seat.efi` `42b60edd…6512cb`, and `devnet-public` (two keyless
providers), `seat.efi` `a987aca1…7d84867`. A second build of `devnet` by `verify.sh` (a fresh clone at the commit, a
cold Cargo target, another path, hours later) gave the same `seat.efi`.

Before any boot, `eventlog.py predict` gave each image's measurement on the three platforms above from their
quotes and event logs:

| Platform | `devnet` | `devnet-public` |
|---|---|---|
| c4-standard-2, MRTD `f21e6b48…` | `8e988dac…a5594210` | `b5efe134…7fb86b55` |
| c3-standard-4, MRTD `f21e6b48…` | `61b0320e…31912cc0` | `25493ca9…b462a635` |
| c4-standard-2, MRTD `8fd75eca…` | `4ec21916…053fb746` | `1199cc70…1c795baf` |

Then `devnet-public` booted on a c4-standard-2 TDX VM in europe-west4-a from a disk `mkdisk.py` made, with a
throwaway owner address and fee payer as its host input, and quoted `b5efe134…7fb86b55`, the predicted value.
Its event log replays to the quote's RTMR0 to RTMR3, and Google's launch endorsement for its MRTD verifies under
`GCE-cc-tcb-root_1` (`gcetcbendorsement verify`) and names that MRTD. The quote and log are in
`seat/image/gcp-2026-12-11/`, and the platform is the first in `RELEASES.json`. The `devnet` image was not booted on
hardware: it reads the chain only with an RPC key, and none was at hand. Its measurement is the prediction above,
made the same way as the one this boot confirmed.

A disk from `mkdisk.py` as it was before this run did not boot. Its FAT32 had 32,768 clusters, fewer than FAT32's
minimum of 65,525, so TDVF read it as FAT16 and found no `BOOTX64.EFI`. `mkdisk.py` now uses one sector per cluster
and refuses a FAT32 with too few clusters. The 2026-12-10 disks had been formatted another way. The run cost about
0.6 instance-hours, and nothing of it is left.

## The test attestation root and the real one: what differs

The local end-to-end run (`seat/image/e2e/`, 9 cases) and the real run share the image recipe, the daemon, the
binding, the program's checks and the client. They differ in:

| | Test root (e2e) | Real (GCP) |
|---|---|---|
| Who signs the quote | `pqtlsn_attest::test_pki`, key in this repository | Intel's quoting enclave; PCK chain to Intel's SGX root |
| Program build | `--features attest-test-root`, one labelled program id | the production build (Intel's root only) |
| Quote device | `TestTd` (cargo feature `test-quote-device`, refused in a release build), registers from the host via fw_cfg, cross-checked against the vTPM's PCR 4/11 | configfs-tsm (`tdx_guest`) |
| MRTD, RTMR0 | computed by the harness from OVMF and the QEMU shape | Google's firmware and the machine type (table above) |
| Collateral | the test PKI's, made by `test_collateral` | Intel's PCS: the TCB info for FMSPC `00806f050000` was 7,798 bytes, posted through the buffer |
| TCB status | whatever the case sets (OutOfDate, revoked, expired are tested) | `UpToDate` today; Intel decides |
| RPC providers | three local TLS proxies under a test CA, switchable to lie, intercept or collude | public providers under Mozilla's roots |
| What it proves | the plumbing and the hostile-host cases | that real hardware signs our binding and reports the registers we compute |
