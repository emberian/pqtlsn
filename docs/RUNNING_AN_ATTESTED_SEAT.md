# Running an attested seat

From "I have an Intel TDX VM" to "my seat is registered and serving". An attested seat is a seat whose keys were made
inside a measured trust domain: a consumer program can accept it by **what it runs** (its image, on a platform it
lists) instead of
by **who it is** (its key). It is an option a consumer chooses, never the default. Read [`DESIGN.md`](DESIGN.md) §11
first; the plain seat is [`RUNNING_A_SEAT.md`](RUNNING_A_SEAT.md).

## What you need

- A TDX confidential VM you can boot from your own image. Google Cloud is the one we describe (prices below).
- A Solana key that will own the seat, with a little SOL (rent for the seat and its attestation account, fees).
- The published seat image `seat.efi` and its release manifest, or this repository to rebuild it
  (`seat/image/README.md`): a reproducible build, so you can check that the file you boot is the one whose
  image consumers list.

## What the seat does when it boots

The image is one file (a UKI: kernel, initrd, command line). Its initrd holds the image's description
(`image.toml`) and a profiles file, both from `seat/image/deployments/<name>/`: the description names the
deployments the TD runs (profiles of the profiles file: devnet, mainnet, or both), how many seat identities of each
run at once, and the session pool they share; each profile's seat entry `attested` carries the daemon's `serve`
table and the image's `attested` table. `/init` runs `pqtlsn-sol --profiles /etc/pqtlsn-sol/profiles.toml seat
supervise /etc/pqtlsn-sol/image.toml`, which runs each identity as its own process ("Several identities in one
TD", below). Inside the trust domain each identity:

1. draws fresh seeds for its ML-DSA-87 link key and its Jorts signing key from the CPU's generator. Nothing is
   written to disk: the Jorts journal, which holds each endorsement's release token and masked secret until its
   release, is on a tmpfs in guest memory, for this boot only ("A reboot", below);
2. takes from the host its deployment's four things below ("What the host gives");
3. reads the chain itself, over TLS to the RPC provider named in its image, under the roots its image pins
   (`attested.rpc_roots`, DER files in the measured initrd: required, never the general web roots), and checks that
   the provider serves the cluster whose genesis hash the image pins. It also bounds its clock by the chain's: every
   30 s it reads the Clock sysvar and refuses every session while its own clock is more than 120 s off;
4. asks the TD for a quote whose `REPORTDATA` binds the program, the genesis, its Jorts key, its link key and the
   hash of a slot a few seconds old (`pqtlsn_attest::binding::report_data`, through Linux's configfs-tsm);
5. is registered in **one transaction**: `CreateSeat`, the secp256r1 precompile instruction carrying the quote's
   three P-256 signatures, and `RegisterAttestedSeat`, signed by the owner key. `CreateSeat` carries the hash of
   the seat's link key, and the program registers only a quote that binds that same link key. The program takes a
   quote only while its slot hash is among the cluster's last 512 (about 3.4 minutes), and an attestation lapses
   two days after its registration, so the seat registers a fresh quote every 12 hours. An attested seat's
   endorsement is taken at `Commit` only while a registration of it counts (the seat account's `ATTESTED_UNTIL`).
   `Release` does not read the registration: a commitment taken in time is released, and paid, after a lapse too;
6. prints the quote, the firmware's event log, the seat address, the image and platform hashes and each registration on the
   serial console;
7. serves, endorses each session's statement and posts its own releases from inside. Its key (65,536 leaves, made at
   boot while the seat reads the host's input and the chain: 8.5 s on two cores of an M2 Max, about 13 s estimated
   on a 2-vCPU TD; the `jorts_key` line prints the time) endorses 65,535 sessions and is
   never rotated: a session is admitted only while a leaf is left for it and for every session
   already admitted, and only while its release can land before the key's expiry slot (the image's
   `expiry_slots`, 17,280,000 slots after boot: at least 30 days, slots counted at the fastest plausible 150 ms;
   43 days at the 215 ms measured on mainnet-beta). When the last leaf is signed, or the expiry is 27,251 slots away
   (`expiry_margin_slots`: an hour's session counted at the fastest slot, the longest commit window, the finalized
   lag and the release window), the seat admits nothing
   more, finishes the releases in flight, and exits. The supervisor starts a successor in its place: a new identity
   with fresh keys, a fresh quote and a new seat account, on the same port, and closes the old seat once nothing it
   endorsed can still be released ("Retiring a seat"). A session whose prover never commits spends its leaf all the
   same.

The supervisor's first line, `image`, names the deployments and their identities, the pool, and the VM's memory
beside it. Each identity's first line, `chain_view`, says what its image pins for its deployment: the program, the
genesis, the RPC hosts, the SHA-256 of each pinned root, and in words what its view of the chain rests on. Every
line of an identity names it: `"identity":"mainnet/1","generation":3` (identity 1 of `mainnet`, its third key).

### What the host gives

Everything else the seat runs or reads is in the measured image. What is **not** measured is the host's to choose,
and it is exactly this: one JSON object, read by each identity when it starts from the instance's metadata
attribute `pqtlsn-host` (Google Cloud) or QEMU's fw_cfg item `opt/pqtlsn/host`, with an entry for each deployment
of the image the host runs, under its profile's name:

    {"devnet":  {"owner": [64 bytes] | "<address>", "payer": [64 bytes], "rpc_key": "…", "endpoint": "host:port"},
     "mainnet": {"owner": …, "payer": …, "rpc_key": "…", "endpoint": "host:port"}}

A deployment the host leaves out is not run this boot: its identities say `not_run` and exit, and the supervisor
does not start them again. Any other key, and any other field in an entry, is refused, so no configuration rides
in beside them. Every identity of a deployment, its successors included, uses that entry's owner, payer and RPC
key. Identity `k` of a deployment listens on its seat entry's port plus `k` and advertises the entry's endpoint
with its port plus `k`: map the VM's ports one to one (on Google Cloud they are; open each in the firewall).

| Input | A host that substitutes it can | Needed for the seat's safety? |
|---|---|---|
| `owner`: the owner's keypair, or its address alone | make another key the seat's owner: that key receives the seat's fees and may close or expire the seat, which stops its releases and leaves the answers it gave attested | no: a consumer accepts an answer by its seat's image, platform and attested key, never by its owner |
| `payer`: a keypair that pays transaction fees | pay from another account, or from an empty one: releases do not land (liveness) | no |
| `rpc_key`: the RPC provider's API key, put where an endpoint in the image says `{rpc_key}` | use another account at the **same** provider (the host name and the roots are in the image; the key is letters, digits, `-` and `_`, in the path or query only), or a refused one: the seat reads nothing (liveness) | no |
| `endpoint`: the `host:port` hint in the attestation account | advertise another address; whoever answers there must still hold the attested link key | no |

Also the host's, as for any VM: the DHCP lease and DNS answers (they choose where a connection goes; TLS decides who
is believed), every packet, the schedule, and the clock up to the 120 s the chain bounds it to. The vTPM's PCRs and
the event log are read only to be printed.

**The RPC key is in no image and no log.** The published image holds `{rpc_key}`; the seat refuses a profile
with a key written into an endpoint, and `seat/image/build.sh` runs that check with the binary it puts in the image.
The console names RPC hosts, never an endpoint's path.

**The owner key.** With the keypair in the seat, the seat registers and re-registers itself; the keypair is then in
your cloud project's instance metadata, readable by Google and by anyone with read access to the project. Make it a
key for this seat alone that holds nothing else: all it can do is collect this seat's fees, close or expire this seat,
and change its endpoint hint. It cannot rotate the seat's key, make the seat's attestation name another TD, or undo
the attestation of an answer the seat released. With the address alone the keypair stays on your own machine: at first boot the seat
prints its quote with the `pqtlsn-sol seat attest register` command for it, a new quote every 150 s until the
attestation shows on chain, and you run that command within 150 s of the quote it names (a quote registers only
while its slot hash is recent). That is the only time the owner signs: the program takes a renewal from any signer
when the fresh quote gives what the record already holds (the same image, platform, machine, link key, root and
endpoint), so the seat renews every 12 hours with its fee payer alone. Every identity is a seat of its own, so with
the address alone each one needs you once: each identity at boot, and each successor (after a key's expiry
nears, its 65,535 endorsements, or a crash), prints its command and waits for you. With the keypair in the TD they register
themselves.

## Several identities in one TD

One VM can serve several deployments and several seat keys of each. The image's `image.toml` says which:

    max_sessions = 4             # the pool: sessions at once, every identity together
    memory_budget_mb = 5376      # and the memory they are admitted for, together
    max_prepared = 1             # of those places, one may hold a session prepared ahead
    [[deployment]]
    profile = "devnet"           # a profile of profiles.toml, its seat entry `attested`
    identities = 1
    [[deployment]]
    profile = "mainnet"
    identities = 2               # two mainnet seats at once, on ports 47920 and 47921

- **Each identity is a seat.** It has its own link key and Jorts key, its own quote, whose `REPORTDATA` binds its
  deployment's program and genesis, its Jorts key and its link key (a devnet identity's quote never registers with
  the mainnet program, and no identity's quote registers another's key), its own seat account, registration and
  12-hourly renewal, its own journal directory (`/var/lib/pqtlsn-seat/<profile>/`, a tmpfs) and its own port (its
  seat entry's port plus its index).
- **One process each, under a supervisor.** `pqtlsn-sol seat supervise` starts every identity as its own `seat
  run`, so each runs exactly the single seat's daemon, and a crash, a memory exhaustion (the kernel's OOM killer
  ends one process) or a spent key ends that identity alone. We chose processes over N identities in one process
  for that reason: a fault in one identity's daemon cannot take another's down, and the daemon needs no change to
  carry several keys. The supervisor holds no seat's key; it copies every identity's lines to the console, whole,
  and replaces an identity that ends: at once after a spent key or one near its expiry (`identity_exited`, then
  `identity_started` with the next generation), after a crash 20 s later, doubling to an hour while it keeps
  crashing within an hour of its start, and after 8 such crashes in a row it leaves that place empty for the boot,
  since every registration leaves rent on the chain. A crashed identity's successor releases what it had endorsed
  and not released (the journal directory is the deployment's, and it is still in memory). Each deployment's closer
  in the supervisor reads the host's input as the identities do and closes the seats they leave behind, its rent
  back to the owner ("Retiring a seat"). If the supervisor itself ends, every identity ends and the VM powers off.
- **Sessions share the VM.** Every session is admitted twice: under its identity's own caps (the seat entry's
  `serve.max_sessions` and `memory_budget_mb`) and under the image's pool, which every identity shares (a lock file
  for each session place and each 64 MiB in guest memory, so an identity that crashes gives its places back with
  its process). A session is admitted for what `pqtlsn_mpc::daemon::session_memory` books for it: what a seat was
  measured to hold for its shape (its engine, its count and length of requests and, under the response check,
  the records its response limit lets the check read), 10% over that, and 128 MiB for what a prover can make the
  link hold (`docs/RUNNING_A_SEAT.md`). The images we ship are sized for the cheapest
  TDX shape, `c4-standard-2` (2 vCPUs, 7 GB; the shape of our real quotes): a pool of 4 sessions and 5,376 MiB (84
  places of 64 MiB), what the TD reports (6,483 MiB) less 1,024 MiB for the kernel, the initrd and the identities' processes
  (the supervisor's `image` line prints the VM's memory beside the pool). An authenticated session for a short
  request is booked 1,400 MiB with the response check and the default response limit, 7 records and 8 KiB (22
  places), and 1,689 MiB at the largest, 256 records (27), 1,049 MiB without the check; an asymmetric one 931 MiB
  checked at the default limit and 1,862 MiB at the largest, 584 MiB not. So that VM carries 4 checked authenticated
  sessions at the default limit, 3 at the largest, and 4 of any other kind (the pool's cap; by memory 5 unchecked
  authenticated, 5 checked and 8 unchecked asymmetric), over every identity together. A response limit costs a
  session 13 to 14 MiB a record past 3 per request up to one segment of the check (16 records), and past that half
  a MiB a record authenticated and 3.3 MiB asymmetric.
- **One prepared session per VM.** `max_prepared = 1` in `image.toml` lets one place of the pool hold a session a
  prover prepared before its request (its warm pool), for any prover key against a 22-bit puzzle (each identity's
  `serve.limits.prepared`: the image lists no prover). It is booked for what it holds until its bind (1,389 to
  1,444 MiB for an authenticated one, by the request length and response ceiling the prover prepared for), and the
  pool admits it only while a running session of its size still fits beside it. While it waits the VM gives up one
  of its 4 running places (two, for a session prepared for 1 KiB requests with a 16 MiB response ceiling: 23
  places, which leave 65 for checked sessions of 22). Once bound, it is that request's running session.
  In `devnet-mainnet` each identity may take 3 sessions and 4,096 MiB, so one busy cluster leaves the other room
  for an authenticated session.
- **What consumers see.** One image covers every identity of the image: each registers it, and a consumer that
  lists it (and the platform) accepts each of them, on the cluster where that identity registered. A successor is a
  new seat address of the same image, with its own attestation account; the answers the old seat released stay
  attested (each request carries the appraisal `Commit` copied into it), its key has nothing left to endorse, and
  its record closes with it. Provers and keepers find the current seats as they find any attested seat: the
  attestation records of the image (`getProgramAccounts`, memcmp 0 = `PQSLATT4`, memcmp 320 = the image, 352 = the
  platform), each checked with
  `attested_seat` (live, registered now), each naming its seat, its link key hash and its `host:port` hint. A prover
  that reaches an old seat's port finds its successor there, whose link key is not the one the old seat's account
  names, and leaves at the hello.
- **An image that serves both clusters is not the mainnet image.** The description and both profiles are in the
  measured initrd, so `devnet-mainnet` has its own image hash, other than `mainnet`'s, and a mainnet consumer that
  lists it accepts a TD that also serves devnet. **The identities share one TD: one kernel and one copy of the seat
  binary, so a flaw in either that one identity's sessions can reach exposes every identity's keys, mainnet's to
  an attacker who only ever spoke to the devnet seat.** And every change to the devnet profile (devnet's program
  was redeployed at new ids on 2026-12-11; a new devnet provider) is a new image, a new image hash, and an image entry
  every mainnet consumer must add.

What to ship: for mainnet consumers, `mainnet` (one deployment; set its `identities = 2` to run two keys at once
without a second VM), and devnet on its own VM, a Spot one if cost matters. `devnet-mainnet` serves both from one
`c4-standard-2` (about $71 a month, against $113 to $142 for two), and its image is what mainnet consumers
then list, with both costs above.

## The steps

1. **Collateral.** The program checks the quote against Intel's collateral already posted on-chain: the PCK CA and
   TCB Signing certificates, the root and PCK CRLs, the TCB info for your platform's FMSPC and the TD QE identity.
   Anyone may post them, with nobody's permission, because every byte is Intel-signed and checked on-chain, and a
   held item is replaced only by a strictly newer one. If yours is missing or old:

       pqtlsn-sol seat attest collateral fetch --quote quote.bin --out collateral.json   # from Intel's PCS
       pqtlsn-sol seat attest collateral post --collateral collateral.json --keypair payer.json

   Most items fit one transaction, verified by the secp256r1 precompile. One that does not (Intel's TCB info for
   the platform of our sample quote was 5,524 B on 2026-12-10, more than a 4,096 B transaction carries) is
   uploaded to a buffer and its signature checked by the program in software, a slice per transaction: for that
   TCB info 14 transactions and about 10.6M CU, at most about 1M CU in one. Posting all six items for that platform
   took 19 transactions. `post` picks the path by size.
   `seat attest collateral keep --fmspc <FMSPC>` (repeated) does both on a schedule for a list of FMSPCs, posting a
   document only when the chain's copy is three days old or Intel's says something new. Seat operators should run
   it; so does our sentry; so may any consumer that cares how fresh the collateral is.
2. **Boot** the image on the TDX VM (Google Cloud below). Watch the serial console.
3. **Check** your seat from anywhere:

       pqtlsn-sol seat attest show <address>
       pqtlsn-sol seat attest verify <address> --quote quote.bin --collateral collateral.json

   `show` reads the seat and attestation accounts and says whether the seat is attested now (`attested_seat`, the
   check of whoever chooses a seat to ask); `verify` checks
   the quote off-chain with the same checker the program uses (`pqtlsn-attest`).
4. **Serve.** Requesters find attested seats with no registry: `getProgramAccounts(program, memcmp 0 = "PQSLATT4",
   memcmp 320 = <image>)` (`pqtlsn_sol_wire::attest::attestation`: 528 bytes, its appraisal at 280, the image at 40
   and the platform at 72 of it). Each attestation names its seat, its `host:port` hint (not attested) and the hash of
   its link key (attested): whoever answers at the hint proves itself with that key.
- **A reboot is a new key, and so a new seat**, for every identity. Register again; the supervisor of the new boot
  closes the old seats (those registered with this boot's endpoints before it began) once nothing they endorsed can
  be released. A TEE seat never rotates its key (the program refuses a rotation of an attested seat): near its
  expiry, or after its 65,535 endorsements, its identity stops and the supervisor starts a successor, a new key and a
  new seat account, without a reboot. The answers the old seat released stay attested.
- **A reboot loses the journal, and with it every release the seat still owed.** Each endorsement's token lives
  only in the TD's memory. A session the seat endorsed before the reboot and had not released is never released:
  if its prover commits it (before the commit-by slot the seat signed), the seat is not paid for it, and after
  its release end the request reopens for another attempt or expires; under the authenticated engine the missing release is
  logged against the old seat (`pqtlsn/unreleased`) and strikes it from that request (`DESIGN.md` §5). Before a restart you plan, stop admitting sessions and wait until the last
  endorsement's release end (its commit-by slot plus `RELEASE_WINDOW_SLOTS`, 1,632 slots) has passed. An unplanned restart (a host's, or the
  cloud's maintenance) does the same to whatever was in flight, and the log names the seat. An identity that
  crashes is not a reboot: its journal is still in the TD's memory, and its successor releases what it owed.

### Google Cloud

TDX machine types: `c3-standard-*` and `c4-standard-*` (not `c4-highcpu-*`: Google refuses a TDX VM on it). The
cheapest is **`c4-standard-2`** (2 vCPUs, 7 GB); `c3-standard-4` is the smallest C3. A TDX VM needs an NVMe boot disk
and no live migration (`--maintenance-policy TERMINATE`). Zones run out: on 2026-12-10 between 23:25 and 23:52 UTC a
`c4-standard-2` TDX VM could be created in us-central1-b, us-east4-c, europe-west4-a, europe-west4-b,
asia-southeast1-a and asia-southeast1-b, and not in us-central1-a/-c/-f, us-east1-b/-c/-d or us-east4-a/-b (resource
pool exhausted); `c3-standard-4` in us-central1-a and -b. Pick the shape first: it is part of the platform.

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

## The image and the platform

A seat is measured by two hashes (`pqtlsn_attest::binding`, version 3), both stored in its attestation account and
copied into every request it commits:

- `IMAGE = SHA-256("pqtlsn/image/v3" ‖ RTMR1 ‖ RTMR2 ‖ RTMR3 ‖ MRCONFIGID ‖ MROWNERCONFIG)`: everything the image's build
  fixes. It is the same on every platform, and it is computed from the build alone (`measure.py`, `eventlog.py
  rtmr1`). RTMR3 is zero because the seat extends nothing after boot, and MRCONFIGID and MROWNERCONFIG are zero
  because a seat is launched without them: a TD that extended RTMR3, or was launched with either set, is another image.
- `PLATFORM = SHA-256("pqtlsn/platform/v3" ‖ MRTD ‖ RTMR0 ‖ TDATTRIBUTES ‖ XFAM)`: the firmware, the VM's
  configuration and ACPI tables, and the host's TD settings. Only a boot shows it.

A consumer accepts a seat iff its image is on its list of images **and** its platform is on its list of platforms
**and** Intel's appraisal of the machine meets its floors. Lists grow as images + platforms: a release adds one image
entry for every platform, and a firmware roll adds one platform entry for every image.

**What a platform entry vouches for.** That a genuine Intel TDX module ran a TD whose firmware is that MRTD (Google's
TDVF build, by Google's endorsement), configured and given the ACPI tables that RTMR0 records (the cloud's ordinary
ones for that machine type), with those TD attributes and that XFAM. There is no "any platform": MRTD is the firmware,
and the firmware itself extends RTMR1 and RTMR2 while it boots, so with any MRTD a host's own firmware writes our
image's values while booting other code, and the image pin proves nothing; RTMR0 (the host's ACPI tables, whose AML
runs in the guest kernel) would be unpinned too. Intel's TCB floors cover the TDX module, the CPU's microcode and the
quoting enclave, never the firmware: "any platform with TCB floors" is any TD the host wants to run.

What each register holds was settled on real hardware (below), from the TD's own event log, which the seat prints at
boot (the `event_log` line, the ACPI CCEL log; `seat/image/eventlog.py log boot.log --quote quote.bin` replays it
into the registers and compares them with the quote):

| Register | Holds | Depends on | In | Known from |
|---|---|---|---|---|
| MRTD | the TD firmware (Google's TDVF build) | the host's firmware build: **two builds were live on 2026-12-10**, and Google changes it without notice | platform | a real boot only |
| RTMR0 | the firmware's configuration, the Secure Boot variables (PK, KEK, db, dbx), the ACPI tables, the UEFI boot variables | the machine type (ACPI: vCPUs, memory) and the firmware build; **not** the zone, nor the image | platform | a real boot only |
| TDATTRIBUTES, XFAM | the host's launch settings (a debug TD is a TDATTRIBUTES bit, refused by the checker; XFAM follows the processors) | the host | platform | a real boot only |
| RTMR1 | "Calling EFI Application", the GPT of the boot disk, the UKI's and the kernel's Authenticode, ExitBootServices | the disk (`mkdisk.py`) and the image; the firmware's four fixed events were equal on both builds seen | image | `eventlog.py rtmr1`, from the image and any one reference log |
| RTMR2 | systemd-stub's measurements of the UKI's sections (`.linux`, `.cmdline`, `.initrd`, `.uname`, `.sbat`) | the image only | image | `measure.py` ("TD with vTPM" model) |
| RTMR3, MRCONFIGID, MROWNERCONFIG | what runs after boot may extend (the seat extends nothing), and two values a launcher may set (a seat is launched without them) | nothing: zero | image | the image |

`seat/image/RELEASES.json` publishes both kinds of entry, each with what checks it ("Rebuild the image and compare"):
an image entry is checked by rebuilding its commit; a platform entry by its evidence, the Intel-signed quote of one
boot, the event log that replays to it, Intel's collateral for the machine at the time named, and Google's launch
endorsement of the MRTD. `eventlog.py predict <reference quote> <reference log> gpt.bin measure.json` prints the image
and platform hashes a new image reports on the platform of a reference boot; with the split, a new release's image
hash is the same on every listed platform, and one boot of the release confirms it.

**When Google rolls its firmware** (a new MRTD and RTMR0), seats booted on the new build report a platform no
consumer lists yet. The order that keeps seats serving: boot one seat on the new build, publish its platform entry
with its evidence, consumers add the platform (one entry, whatever images they list: `pqtlsn-sol measurements
follow`), and only then do operators reboot their seats (a running seat keeps its attestation; only a reboot
measures again). A consumer that lists only today's platforms stops accepting new seats on the day of a roll, and
never accepts a wrong one.

## What the operator can and cannot do

| The host (you, or your cloud) can | It cannot |
|---|---|
| stop, starve, delay or cut the seat; refuse it network; skew its clock by up to 120 s; restart it, which loses the releases it still owed and has each one a prover commits logged against the seat as unreleased | read or change the seat's keys or memory (TDX), short of the physical attacks below |
| hand it an old disk or journal | do anything with it: there is nothing on disk, and a key never outlives the boot that made it |
| intercept its RPC traffic | be believed without a certificate for the provider's name under the roots pinned in the image |
| close the seat, collect its fees, change its endpoint hint (the owner key) | make the seat sign for anything else, or move its attestation to another key |
| boot other code, another command line, extra files on the ESP, a debug TD, another machine type | make any of them attest as this image on a listed platform: each reports another image or platform, or is refused (`seat/image/e2e`, cases `cmdline`, `esp`, `debug`, `measurement`) |

### The seat's view of the chain

The seat reads the chain from the one RPC provider its image names; the public mainnet seat names Helius
(`mainnet.helius-rpc.com`), under Let's Encrypt's two ISRG roots, so a host on its network path is believed only with
a certificate for that name from those roots. If the provider changes certificate authority, the seat can no longer
read the chain and stops serving until a new image (a new image hash) pins the new roots.

## The operator's procedures

Rehearse each on `seat/image/e2e` (QEMU, the test root) before doing it on a cloud.

### First boot and registration

1. Build the image from the release commit and check it against `seat/image/RELEASES.json` ("Rebuild the image and
   compare"). Make the disk with `seat/image/mkdisk.py` (its partition table is measured) and import it (Google
   Cloud, above).
2. Make two keys for each deployment the image runs, for its seats alone: the owner (`solana-keygen new`) and the
   fee payer. Fund each payer for the registrations (rent for each seat, its key record and its attestation account,
   about 0.024 SOL at mainnet's rent on 2026-12-12, 0.022 of it the seat's leaf bitmap, all of it back when the
   seat is closed, plus fees: once for each identity at boot and once for each successor, which comes with the key's
   expiry) and for a 5,000-lamport fee per release, plus the priority fee the
   image sets.
3. Post collateral for your platform if it is missing or old (next procedure).
4. Create the instance with a machine type a published platform names and the metadata attribute `pqtlsn-host` holding
   the JSON above, and open each identity's port in the firewall. Read the serial console: the supervisor's `image`
   (`pool_fits` should say `yes`) and `identity_started`, then for each identity `chain_view`, `keys`, `host_input`
   (it shows addresses and whether a key was given, never a key), `clock`, `quote`, `event_log`, `seat`,
   `registered`.
5. Check from another machine: `pqtlsn-sol seat attest show <the seat>`, and that the image and the platform on the
   `quote` line are published (`pqtlsn-sol measurements check`). If the platform is not, the cloud's firmware has
   changed: do "a firmware roll" before anything else.
6. `register_refused` repeats every 20 s with the program's reason until the cause is fixed (collateral missing or
   older than the program accepts; a TCB status worse than accepted; a payer without funds).

### Collateral: who posts it, how often, what it costs, what a lapse looks like

- **Who.** Anyone: every byte is Intel-signed and checked by the program, and an item is replaced only by a newer
  one. In practice the operator of each seat, for its own platform (its FMSPC), because a seat whose collateral
  lapses cannot renew and then is committed with no more. Run `pqtlsn-sol seat attest collateral keep` on a machine that is **not** the seat (the seat
  has no Intel endpoint pinned and fetches nothing).
- **How often.** At registration the program wants the TCB info, the QE identity and the PCK CRL issued within the
  last 7 days, and the seat registers every 12 hours. Intel's service signs a fresh TCB info on each request, the
  same verdict with a new date. `keep` fetches every 12 hours (`--every-s`, at most four days) and posts a document
  when the chain's copy is three days old, or at once when Intel's says something the chain's does not (a revoked
  certificate in a CRL, a changed TCB level, status or advisory): what a registration meets is at most three and a
  half days old, and a keeper may be down three and a half days before registrations stop. A round that posts
  nothing sends no transaction.
- **What it costs.** For the platform of our real quotes (FMSPC `00806f050000`, TCB info 7,798 bytes) one full round
  is some 20 transactions, most of them slices of the TCB info's signature check, about 10 million compute units in
  all; at 5,000 lamports a signature that is on the order of 0.0001 SOL a round. Rent is paid once per item. This
  has been measured in LiteSVM, not yet on a live cluster.
- **When it lapses.** The seat's next registration is refused (`register_refused`, with the program's reason); two
  days after its last good registration the attestation lapses: `attested_seat()` no longer returns the seat, so
  whoever chooses a seat passes it by, and the program refuses a `Commit` of its endorsement
  (`ATTESTATION_LAPSED`). A commitment taken before the lapse is still released and paid. From an hour plus the
  largest commit window (888 slots and the finalized lag, about 552 s) before the lapse, the seat admits no session, and it
  admits again once a registration lands: collateral posted, renewal retried every 20 s. The answers committed
  before the lapse stay attested.
- **A renewal says what the platform is now.** The program takes a renewal only from the TD the record names, and
  writes the fresh appraisal whatever it is: if Intel comes to rate the platform worse while still accepting it, the
  running seat renews under the new rating. Every `Commit` copies the appraisal into its request, so an answer given
  before the renewal keeps the rating it was taken under, and each consumer's own floors (status, TCB date,
  evaluation number) decide whether it takes the answers after.

### A firmware roll by the cloud

Google changes the TD firmware without notice. MRTD names the firmware build and RTMR0 the machine type under it, so
a roll gives every seat that **boots** afterwards a platform no consumer lists. On 2026-12-10 two builds were live
at once for one machine type, in different zones. A running seat keeps its registers; but TDX VMs cannot be
live-migrated, so host maintenance stops and restarts the instance, and a restart is a new boot, a new key, a new
seat, and possibly the new firmware.

- **One fixed machine type per seat**, named in each platform entry: `<machine type>/<first 8 hex digits of
  MRTD>`. Do not resize; another shape is another platform.
- **Watch.** Weekly, and before any restart you plan, boot a second instance of the same image and machine type for a
  few minutes with a throwaway owner key and read its `quote` line. If its platform is published, nothing has
  changed.
- **If it is new**, publish before any production seat restarts: add one platform entry to
  `seat/image/RELEASES.json` (whatever images are listed), its registers and platform hash, and beside it the evidence
  under `seat/image/gcp-<date>/`: the quote; the event log (it must replay to the quote's RTMR0 to RTMR3); Intel's
  collateral for the machine's FMSPC (`pqtlsn-sol seat attest collateral fetch --quote quote.bin --out
  collateral.json`) and the Unix time the entry is checked at (`checked_at`, within 7 days of the collateral's
  issue); and Google's signed launch endorsement for the MRTD
  (`https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm/tdx/<MRTD hex>.binarypb`, verified with Google's
  `gce-tcb-verifier` under `GCE-cc-tcb-root_1.crt`), which shows the MRTD is a firmware Google built. An MRTD with no
  endorsement is not added. `python3 seat/image/releases.py lint` checks the entry from its evidence (Intel's
  signature chain over the quote, the log replay, the collateral's FMSPC and dates, the endorsement's signature chain to
  Google's pinned `GCE-cc-tcb-root_1` and its signed MRTD);
  `pqtlsn-sol measurements check` checks it again in Rust, Intel's full verification of the quote against the
  collateral at `checked_at` included.
- **Consumers add the platform** to their own lists: a transaction by each application's authority; nobody can do
  it for them. `pqtlsn-sol measurements follow --deployment <name>` reads `RELEASES.json`, checks every entry from
  its evidence itself, and for every application your keypair administers (the example consumer's policy, your
  sentry) prints the new images and platforms; with `--send` it sends one transaction for each, everything else the
  application holds kept. Lists fixed at creation (a lockfile attestation, an escrow payment, a feeds tally or
  sponsorship) are reported, not touched: a new one takes the new platform. Until a consumer has acted, it does not
  accept seats on the new firmware: they go unused, never wrongly accepted.
- **An unplanned restart onto an unlisted platform** therefore takes the public seat out of use for each consumer
  until that consumer adds the platform. Publish the entry the same day; say on the page that the seat is waiting.

### Disclosure day

When a break of TDX, of this image, or of a firmware build becomes public, **nobody can halt admission**: the
program has no registry and no key that removes an image or a platform, by design. The lever is each consumer's own
lists.

- **A consumer** drops the affected images or platforms from its lists, or raises its floor: require `UpToDate`, a
  later least TCB date or evaluation number (once Intel has published the fixed level), the advisory's number
  refused. It is one transaction by the consumer's authority: `pqtlsn-sol measurements follow --send` once the
  entries are marked withdrawn, or for the example consumer `pqtlsn-sol consumer set-attested` with `--image`,
  `--platform`, `--up-to-date-only`, `--min-tcb-date`, `--min-tcb-eval`, `--refuse-advisory` (the whole policy is
  replaced, so give every flag again); the sentry and the apps' CLIs take `--min-tcb-date` and `--min-tcb-eval` too.
  The lists and the floors judge the answers a seat already released as well as new ones: they are the only thing
  that refuses a past answer. A consumer that cannot move quickly should not accept seats by image alone.
- **We** mark the entries `withdrawn` in `seat/image/RELEASES.json` with the date and the reason, publish a
  security advisory on the repository, and put the same sentence at the top of the page (`sol/prove/`). Those three
  places are where a consumer looks. We expire our own seat (`pqtlsn-sol seat expire`), which stops it from
  releasing anything more; other operators' seats of the same image are theirs to stop. Expiring a seat
  does not un-accept the answers it already released: an answer is attested by its commitment, and afterwards only
  a consumer's own list and floors refuse it.
- **An attestation lapses by itself two days after its last registration**, and a registration needs collateral at
  most 7 days old, so once Intel's collateral names the fix and it is posted, seats on unfixed platforms stop
  registering without anyone acting, and two days later are committed with no more. Between the disclosure and Intel's
  collateral, and for every answer released before the lapse, only consumers' lists act.

### Retiring a seat

While the TD runs, the supervisor closes every seat an identity leaves behind (a spent key, a key near its expiry,
a crash) and, at boot, those of the previous boot (registered with one of this boot's endpoints before it began;
with no endpoint hint it cannot tell boots apart and leaves them to you): each once no request committed with it is
still inside its release window, `CloseSeat` signed by the owner's keypair from the host's input, and the seat's
attestation record's `CloseAttestation` in the same transaction (`seat_closed` on the console, both rents back to
the owner). With the owner's address only, it prints `seat_close_outside` with the command for you to run, and
closes the record (no signature needed) once the seat is gone. When you stop an instance for good, its keys are gone with its memory, and nothing can sign
as any of its seats again; with each deployment's owner key, for every seat the console's `seat` lines name that is
not closed yet, `pqtlsn-sol seat expire <seat>` (if it should end before its expiry slot) and
`pqtlsn-sol seat close <seat>`, which closes its attestation record in the same transaction. Retiring a seat does
not touch the answers it gave: a consumer that accepts by image reads the appraisal `Commit` copied into each
request, and takes them as before. Closing returns the seat account's whole rent (847,175 lamports at mainnet's rent)
and the record's (1,689,200). A record whose seat expired, or was closed without it, is closed by anyone with
`pqtlsn-sol seat attest close <seat>`, its rent to the payer it names. What stays for good is the key record (350,200
lamports: it is what stops a key from ever being registered twice, and so a closed seat's address from naming a seat
again). Delete the instance, its disk and the
`pqtlsn-host` metadata, and stop funding the payer.

## Rebuild the image and compare

No cloud account is needed to check that a published image is this source:

    git clone https://github.com/emberian/pqtlsn && cd pqtlsn
    seat/image/verify.sh <deployment> <commit>

on any x86_64 Linux machine with `git`, `python3`, `curl`, `ar`, `tar`, `xz` and `rustup`. It builds the image from
that commit's export and nothing else (`build.sh`), and compares `seat.efi`'s SHA-256, RTMR2, and RTMR1 (from the
build's own GPT and the firmware events of every listed platform's event log) with the image entry of
`seat/image/RELEASES.json` for that deployment and commit, and prints the image hash. `RELEASES.json` (format 3) is
the history, in two lists:

- **images**: every released image with its deployment, commit and date, its `seat.efi` hash, its RTMR1, RTMR2, RTMR3,
  MRCONFIGID and MROWNERCONFIG, its image hash, and the quotes of boots of it, if any (`seen`);
- **platforms**: every (machine type, firmware build) seen, with MRTD, RTMR0, TDATTRIBUTES, XFAM, the platform hash,
  the date first seen, and its evidence (quote, event log, Intel's collateral and the time it is checked at, Google's
  launch endorsement).

An entry is marked `withdrawn` (a date and a reason) when it must no longer be accepted. What a rebuild cannot give
is a platform: it is Google's firmware and its description of the machine. For those the evidence is the
Intel-signed quote, the event log that replays to it, and Google's launch endorsement, and nobody needs to sign the
file for a platform entry to be believed: `releases.py lint` and `pqtlsn-sol measurements check` check every entry
from its evidence. The one statement the file makes that its evidence cannot is "this commit is a release", which is
the repository's.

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

On Solana: the seat, its key record and the attestation account cost rent, of which closing the seat returns
the seat account's and the attestation account's ("Retiring a seat"); each release and settlement costs a transaction fee. Posting collateral costs rent for the held items
(once per item; replacements reuse the account) and fees.

**Earnings.** The seat fee of each request it releases (but a NO_ANSWER of a request without the response check,
whose seat fee goes back to the requester; DESIGN.md §4), paid at `Settle` to the owner's DREGG account (DESIGN.md
§4, "Outcomes and fees"; you set the least fee you work for, the seat entry's `min_fee`). How many requests a seat gets depends on how many
consumers accept it, which nothing yet measures. On devnet the token is a test token and earns nothing.

## What is checked, and what is not

**What the program checks when a seat registers** (`sol/program/src/attest.rs`, `sol/attest`): Intel's
ECDSA signatures over the PCK certificate, the quoting enclave's report and the TD report, the first under a PCK CA
certificate itself checked under Intel's root key, which is a constant of the program; that neither certificate is
on Intel's revocation lists as posted; the quoting enclave against Intel's QE identity; the platform's and the TDX
module's TCB level against Intel's TCB info, with the status and its date recorded; that the TD is not a debug TD;
that the quote binds this program, this cluster, this seat's key, its link key and a slot hash the cluster still
holds; that the collateral is recent. It records the image and the platform; it does not judge them.

**What a consumer program checks when it accepts an answer** (`sol/consumer/src/attested.rs`,
`pqtlsn_sol_wire::attest::attested_answer`): that the request was released, that the appraisal `Commit` copied into
it from its seat's record was made under Intel's root, and its own policy: the images and platforms it lists, the
TCB status and least TCB date it wants. It reads no record, no seat account and no clock, because the program already made sure of the
rest when the commitment landed: a seat is attested only if it never rotated and its key never endorsed a
commitment before, an attested seat never rotates, its endorsement is taken at `Commit` only while a registration
of it counts, and nobody, its owner included, makes its record name another TD. So the answer
was endorsed by the key the record names, at most two days after a fresh quote of that TD was checked, and that stays true whatever becomes of the seat. Someone choosing a seat to ask checks
instead that it is attested now (`attested_seat`).

**What nobody checks on-chain:** that the measured image is right; where the machine is or who can touch it; that
the RPC provider tells the seat the truth; that Intel's keys, firmware and judgement are sound.

So an accepted answer says: *Intel said, at most two days before this answer was committed, that a machine it
considered current ran this image on this platform, and the image made the key that endorsed the statement and its
records.* It is
a fact about the commitment, so it does not expire and the seat's owner cannot take it back. Read these beside it:

- **Admission is classical.** It rests on Intel's ECDSA P-256 signatures. P-256 is not post-quantum, and it is below
  what the NSA accepts for its own systems (its CNSA suite never included P-256, and CNSA 2.0 retires ECDSA
  altogether in favour of ML-DSA). Whoever can forge those signatures can register a seat that runs anything.
  Everything a seat signs **after** admission is post-quantum: its link transcripts and statements under ML-DSA-87,
  its endorsements under Jorts, a hash-based signature. A forged admission is not a forged answer by an honest seat;
  it is a dishonest seat.
- **Physical access forges quotes.** Memory-bus interposers (BadRAM, Battering RAM, WireTap, TEE.fail, 2024 to
  2025) broke TDX and SEV-SNP memory protection and extracted attestation keys with hardware costing under a
  thousand dollars; a quote made with an extracted key verifies as `UpToDate`. Intel treats this as out of scope.
  Attestation says what runs, not where or in whose hands. **A consumer should pin where a seat runs** as well as
  what it runs: accept only platforms whose MRTD is a cloud's endorsed firmware (every published platform entry
  carries the endorsement), and know
  that this still trusts the cloud's staff and the cloud's word that the machine is theirs. Anyone with a TDX
  machine on a bench and an interposer can be "a seat running this image" that signs what it likes. The program
  cannot tell, and this design has no registry that could.
- **For a seat accepted by image alone, the TEE is the whole answer to whether that seat leaks or withholds its
  share.** The MPC protocol protects the prover's secrets from the seat and the transcript's truth from the prover;
  it does not make a seat honest. A named seat answers with its operator's name. A seat accepted only for its image
  and platform answers with TDX, the image, the cloud's firmware, and nothing else. This is an option a consumer chooses,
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
- **An image hash pins bugs as faithfully as code**, and names configuration as well as code. It means something
  only because others can rebuild the image to the same hash ("Rebuild the image and compare").
- **It does not make one operator into many.** Two attested seats in one cloud account are one cloud account, and
  every TDX seat anywhere shares one vendor.
- **The program is upgradeable by its author** on mainnet, and an upgrade can change every check described here.

### One running copy

A Jorts key signs each of its leaves once. Two running copies of one seat would share its key and its leaf journal,
and could sign two endorsements under one leaf. What keeps a seat to one copy:

- Its keys and journal live only in the TD's private memory, which the TDX module encrypts and integrity-protects
  with keys no software outside the TD holds; its CPU state is in control structures only the module reads (Intel,
  *TDX Module Base Architecture Specification* 348549-006, April 2025, §2.5).
- The only way the TDX module copies a running TD's state into another TD is migration (`TDH.EXPORT.*`,
  `TDH.IMPORT.*`), for a TD created with `ATTRIBUTES.MIGRATABLE` set, and even then its commitment protocol keeps
  the source and the destination from both running (Intel, *TDX Module Architecture Specification: TD Migration*
  348550-003, November 2023, §2.5.6 and Table 2.2). The checker refuses a quote whose TD attributes set `MIGRATABLE`
  (`sol/attest/src/verify.rs`, `td_attributes`; test `td_attribute_bits`), so a registered seat is a TD
  its module will not export.
- Google Cloud offers no live migration on its TDX machine types and refuses to suspend a Confidential VM
  (`UNSUPPORTED_OPERATION`): [supported configurations](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/supported-configurations),
  [suspend and resume](https://docs.cloud.google.com/compute/docs/troubleshooting/troubleshooting-suspend-resume).
  Disk snapshots and machine images hold no memory, and the seat keeps nothing on disk.

What this rests on, then, is the TDX module and the CPU. TDX's memory integrity has no freshness, so an attacker on the
memory bus could replay an old copy of the journal's memory (the interposers above), and a flaw in the TDX module
(whose version Intel's TCB info appraises) would undo the second point. If one copy fails, two endorsements can be
signed under one leaf: the program lets at most one `Commit` take a leaf, but that leaf's one-time unforgeability is
gone.

We do not call any of this trustless or permissionless. "Verified on-chain" means the first paragraph of this
section, and nothing in the third.

## Other TEEs

A consumer program accepts only Intel TDX seats: the program checks the quote's ECDSA P-256 chain with Solana's
secp256r1 precompile. AMD SEV-SNP and AWS Nitro sign with ECDSA P-384, which Solana cannot verify within a
transaction's budget (about 43 million CU per signature in a program), so no seat of theirs is served.

## The test attestation root

`--features attest-test-root` builds the program with a **test** root in place of Intel's. Its private key is in this
repository, so a seat it accepts proves the plumbing, never a TEE. Such a build serves attested seats at one program
id named when it was built, records the test root in every attestation it writes (`appraisal.ROOT`), and every
consumer names the root it accepts (`attested_answer(..., &INTEL_ROOT)`), so its records can never be read as Intel's
(`sol/DEPLOY.md`). It is how the whole flow runs end to end without TDX hardware: `seat/image/e2e/`.

## Measured on real TDX hardware (Google Cloud, 2026-12-10)

A seat image built from this tree booted on Google Cloud TDX VMs, took real Intel-signed quotes through configfs-tsm
over its own keys, and printed its event log. The image: `seat/image/build.sh` (release variant) with
`rootfs/etc/pqtlsn-seat.json` (the configuration file of the time) set to devnet (program `6XuB9Bsd…d55u`, genesis `EtWTRABZ…rZBG`, endpoints
`api.devnet.solana.com` and `api.devnet.sonic.game`), `seat.efi` `d6a920bf20162fff4001e89b0f85cdc793bfc1577195451e2dff64d98d818344`
(its `measure.json` is in `seat/image/gcp-2026-12-10/`). It was a test of the platforms, not a release: its image
is not published, and the platforms it booted on are (`RELEASES.json`'s platform entries carry these quotes as their
evidence).

| Machine type | Zones booted | MRTD | RTMR0 | Platform (from its quote) | Image (from its quote) |
|---|---|---|---|---|---|
| c3-standard-4 | us-central1-a, us-central1-b | `f21e6b48…31e5d3` | `48ab35e1…2f9693` | `c650051e…15be6542` | `34d86d70…57831145` |
| c4-standard-2 | us-central1-b, europe-west4-a, asia-southeast1-a | `f21e6b48…31e5d3` | `f02b427b…30eea4` | `4b804665…340979c4` | `34d86d70…57831145` |
| c4-standard-2 | us-east4-c, europe-west4-b | `8fd75eca…8912c5` (another TDVF build) | `d694f969…f1ed3b` | `4b2fa09f…5b813ff22e` | `34d86d70…57831145` |

One image on three platforms: the image hash is the same on each (`sol/attest/tests/real_quotes.rs`,
`gcp_quotes_split_into_image_and_platform`). On these quotes RTMR3, MRCONFIGID and MROWNERCONFIG are zero;
TDATTRIBUTES (`0000001000000000`, SEPT_VE_DISABLE only) and XFAM (`e702060000000000`) are equal on all three. On
2026-12-12 every one of them passes Intel's verification against Intel's collateral of that day (`early`, evaluation
22: `UpToDate`, TCB date 2026-08-12; `seat/image/gcp-2026-12-12/`), and Google's launch endorsements of both MRTDs
name them.

Full values: the quotes and event logs in `seat/image/gcp-2026-12-10/`
(`eventlog.py log <file>.ccel --quote <file>.quote`). In every boot RTMR1 was `be43d874…7474cdc`, which
`eventlog.py rtmr1` predicts from `mkdisk.py`'s GPT and `measure.py`'s Authenticode digests, and RTMR2 was
`ae36cd0c…a5ce086`, `measure.py`'s "TD with vTPM" model (GCP's TDX VMs have a vTPM, so the kernel EFI stub's PCR 9
events go to the vTPM and not to RTMR2). A reset reported the same registers with new keys. The same shape gave the
same RTMR0 in different zones and regions; another shape or another firmware build gave another.

What was checked with those quotes:
- **Off-chain**, under Intel's real root (`pqtlsn seat-attestation verify` as the CLI was then, now `pqtlsn-sol
  seat attest verify`; collateral from Intel's PCS by `seat attest collateral fetch`): the quote, the PCK chain, the QE, the TCB level (`UpToDate`, FMSPC
  `00806f050000`, TCB date 2025-08-13, evaluation 20) and the binding of the seat's keys.
- **On-chain**, on a local validator (Agave 4.5) running the production build (Intel's root only) at the devnet
  program id, with the seat account created for devnet's genesis (the program takes the genesis from the seat, so a
  devnet-bound quote checks there): the outside registration (now `pqtlsn-sol seat attest register --create
--post-collateral`) first posted Intel's
  collateral fetched from PCS that hour (both CAs, both CRLs, the QE identity, and the 7,798-byte TCB info through
  the buffer: 3 writes and 12 verifying transactions, 10.66M CU), then registered in one 3,579-byte transaction at
  59,865 CU. The attestation account holds status `UpToDate`, FMSPC `00806f050000`, TCB date 2025-08-13, Intel's
  root, and the seat's key, link-key hash, measurement (`94da64a1…`, version 1, the one hash of all registers the program then recorded) and quote digest exactly as the seat printed
  them. The same quote offered for another key was refused before any transaction (the binding).
- **The seat's own chain view inside the TD**: it read devnet over TLS (X25519MLKEM768) from inside, checked the
  genesis, and its clock guard saw 1 s of skew against chain time.

The cost of these runs: about 0.9 instance-hours, under one dollar. Nothing of them is left running.

## The first release on real TDX hardware (2026-12-11)

The release images of commit `cd508ea` (`seat/image/RELEASES.json`): `devnet` (one provider, `devnet.helius-rpc.com`,
ISRG Root X1 and X2 pinned, the key from the host), `seat.efi` `42b60edd…6512cb`, and `devnet-public` (two keyless
providers), `seat.efi` `a987aca1…7d84867`. A second build of `devnet` by `verify.sh` (a fresh clone at the commit, a
cold Cargo target, another path, hours later) gave the same `seat.efi`.

Before any boot, `measure.py` and `eventlog.py rtmr1` (from `mkdisk.py`'s GPT and the firmware events of the
logs above) gave each image's registers, so its image hash: `devnet` `e093b1b8…cc2580e5`, `devnet-public`
`6f96088c…7db674c8`, the same on all three platforms above.

Then `devnet-public` booted on a c4-standard-2 TDX VM in europe-west4-a from a disk `mkdisk.py` made, with a
throwaway owner address and fee payer as its host input, and quoted image `6f96088c…7db674c8` on platform
`4b804665…340979c4`: the predicted image, on the platform the 2026-12-10 boot of another image had shown (RTMR0
`f02b427b…` both times: RTMR0 does not depend on the image). Its event log replays to the quote's RTMR0 to RTMR3, and
Google's launch endorsement for its MRTD verifies under `GCE-cc-tcb-root_1` (`gcetcbendorsement verify`) and names
that MRTD. The quote and log are in `seat/image/gcp-2026-12-11/`; the quote is the `devnet-public` image entry's
`seen` boot and the evidence of the platform `c4-standard-2/f21e6b48` in `RELEASES.json`. The `devnet` image was not
booted on hardware: it reads the chain only with an RPC key, and none was at hand. Its image hash is computed from its
build, as `devnet-public`'s was before its boot confirmed it.

A disk from `mkdisk.py` as it was before this run did not boot. Its FAT32 had 32,768 clusters, fewer than FAT32's
minimum of 65,525, so TDVF read it as FAT16 and found no `BOOTX64.EFI`. `mkdisk.py` now uses one sector per cluster
and refuses a FAT32 with too few clusters. The 2026-12-10 disks had been formatted another way. The run cost about
0.6 instance-hours, and nothing of it is left.

## The devnet attested seat on Google Cloud (2026-12-12)

The `devnet-mainnet` image of `2375947` (devnet's deployed `18f6548` with its site and the devnet profiles where
devnet's seats serve any host) plus one line, the mainnet program id `8MbybwHz…` in the mainnet profile so the build
accepts it (that line is in main since; no commit holds exactly this tree), built on persvati by `build.sh`'s release
variant from a local commit of that tree: `seat.efi` `feb4f5020eb8c162993d1f04bc90f46e32fba71c6176641449125af351e65dfa`.
Before the boot, `eventlog.py predict` gave its image hash `49fea21149fa9f9d1bd0a4e03d98d5af8cc024b48a4fd22f3e4fc5b1768a6d3d`
on both `c4-standard-2` firmware builds (platform `4b804665…` under MRTD `f21e6b48…`, `4b2fa09f…` under `8fd75eca…`).

It boots on `pqtlsn-seat`, a `c4-standard-2` TDX VM in us-central1-b (on demand, **$0.096866/h** list as created,
about $70.71 a month, plus its 4 GB hyperdisk-balanced boot disk at $0.32 a month and a static address), from the image
`pqtlsn-seat-devnet-mainnet-feb4f502` imported from `mkdisk.py`'s disk, with a host input holding a `devnet` entry
only. The relay beside it is `pqtlsn-relay`, an `e2-micro` in the same zone (**$0.008376/h** list, inside the free
tier). Names, addresses, the creation commands and the delete commands are in `sol/DEVNET.md` ("The attested seat and
the relay on Google Cloud"); in short, after retiring the seat:

    gcloud compute instances delete pqtlsn-seat pqtlsn-relay --zone us-central1-b
    gcloud compute addresses delete pqtlsn-seat-ip pqtlsn-relay-ip --region us-central1
    gcloud compute firewall-rules delete pqtlsn-seat-devnet pqtlsn-relay
    gcloud compute images delete pqtlsn-seat-devnet-mainnet-feb4f502

What the console showed, in order: the supervisor's `image` line (`devnetx1,mainnetx2`, the VM's memory 6,483 MiB),
both mainnet identities `not_run` ("the host's input has no entry \"mainnet\"") and exited for the boot, the devnet
identity's `chain_view` (devnet.helius-rpc.com under ISRG X1/X2), `clock` (1 s of skew), `event_log`, its Jorts key
(20.0 s on the TD's two vCPUs), the seat `BgHvYXM8WqynUvjjhQ7293rgwx1qxeW1XtYqLFFXvnfc`, and its `quote`: image
`49fea211…6a6d3d`, the predicted one, on platform `4b2fa09f…5b813ff22e` (`c4-standard-2/8fd75eca`, published:
us-central1-b served that TDVF build that day, where the 2026-12-10 boot there had seen `f21e6b48`). The event log
replays to the quote's RTMR0 to RTMR3, and `seat attest verify` checks the quote under Intel's root (UpToDate, TCB date
2026-08-12, evaluation 22, FMSPC `20a06d080000`). Its registrations were refused (`InvalidAccountData`) until Intel's
collateral for that FMSPC was on the redeployed program: posted from the Mac by the seat's payer, 19 transactions,
10.9M CU, then the seat's next try registered (2026-12-12 18:30:08 UTC, one 3,752-byte transaction of 108,307 CU,
[5BJkaxdN…](https://explorer.solana.com/tx/5BJkaxdNnZ14CmLTtZ4Ugd5aQobkvD5htYVUMq6Z6XXJWWxfwnhQZVkvPLdKbqTFnQ4kUygokxXEw3UEfLQoC2KH?cluster=devnet)).
The quote it registered and the event log are `seat/image/gcp-2026-12-12/devnet-mainnet.c4-standard-2.8fd75eca.{quote,ccel}`
(`releases.py lint` verifies them as an image entry's `seen` boot). The image is not in `RELEASES.json`: a release is a
commit's, and its entry comes with the rebuild from the next gated head, when devnet is redeployed and the image hash
changes with its program id.

Through it, on devnet (`sol/DEVNET.md`, "The attested seat on Google Cloud" under Runs, every signature there): a pool
request under the response check, committed by the listed bb2 prover and released by the seat from inside the TD; the
example consumer, whose policy lists this image on both `c4-standard-2` platforms, taking two of its answers by
`use-attested`, and refusing the second under a policy without the image (`IMAGE`) and under one without its platform
(`PLATFORM`); and a crates.io sentry that lists no seat address, only the image and the platforms, recording a reading
the seat served.

The image's pool does not fit the VM it is sized for: the supervisor's `image` line says `pool_fits: no: the pool and
1024 MiB for the rest are more than the VM has`. A `c4-standard-2` TD reports 6,483 MiB, and the image as booted asked
5,632 MiB for sessions plus 1,024 MiB for the rest; the images now ask 5,376 MiB (84 places), which fits.

## The test attestation root and the real one: what differs

The local end-to-end run (`seat/image/e2e/`, its cases in its README) and the real run share the image recipe, the daemon, the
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
