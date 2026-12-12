# The seat's boot image (TEE seats)

A seat that runs inside a confidential VM (first target: Intel TDX on GCP `c3-standard-4`) boots one
file: a UKI (Unified Kernel Image), which is systemd-stub with the kernel, the initrd and the kernel
command line as PE sections. The initrd holds a static `pqtlsn`, its configuration, busybox and a
handful of kernel modules. The UKI's bytes, and with them its measurements, are reproducible: anyone
can rebuild it from this tree and get the same SHA-256.

## What is in it

| Part | From |
|---|---|
| `.linux` | Debian 13 `linux-image-6.12.118+deb13-cloud-amd64-unsigned` (TDX guest built in; virtio-net, gVNIC, configfs-tsm and `tdx-guest` as modules) |
| stub | Debian 13 `systemd-boot-efi` 257.13 (`linuxx64.efi.stub`), assembled by that release's `ukify` with Debian's `python3-pefile` |
| `.initrd` | uncompressed newc cpio (`mkcpio.py`): `/init`, `/bin/busybox` (Debian `busybox-static` 1.37.0), `/usr/bin/pqtlsn-sol`, `/etc/pqtlsn-sol/image.toml`, `/etc/pqtlsn-sol/profiles.toml` and `/etc/pqtlsn-sol/rpc-roots/*.der` (the deployment), `/etc/udhcpc.script`, `/etc/hosts`, the modules |
| `.cmdline` | `cmdline`: `console=ttyS0,115200 random.trust_cpu=on random.trust_bootloader=off panic=0` |
| `.uname` | the kernel's release string |
| no `.osrel` | systemd-stub would pass it to the kernel as a second, generated cpio, and the initrd the kernel measures would no longer be `.initrd` alone |
| `pqtlsn` | this tree, `cargo build --locked --release -p pqtlsn-cli --target x86_64-unknown-linux-musl`, Rust 1.99.1, C (aws-lc-sys) and link by Bootlin's `x86-64--musl--stable-2026.08-1` |

Every outside input and its SHA-256 is in `pins.txt`. Two sets of TLS roots are in the image: the
roots the seat's RPC provider must chain to are the deployment's DER files (pinned: a seat never
reads the chain under the general web roots), and the roots for the servers it notarizes are
compiled into `pqtlsn-sol` (`webpki-roots`, pinned by `Cargo.lock`).

`/init` mounts proc, sysfs, devtmpfs and configfs, turns SysRq off, loads the modules, mounts tmpfs on
`/var/lib/pqtlsn-seat` (the seats' journals and releases, a directory per deployment, guest memory only) and
`/tmp`, takes a DHCP lease on the first interface that answers (busybox `udhcpc`, which stays to renew it),
prints the clock and, if a TPM is present, its PCRs 4, 9, 11, 12 and 13, then runs `pqtlsn-sol --profiles
/etc/pqtlsn-sol/profiles.toml seat supervise /etc/pqtlsn-sol/image.toml`: the supervisor, which runs each seat
identity the image's description names as its own `pqtlsn-sol seat run attested --identity <profile>/<k>`
process and starts a successor with a fresh key when one ends (`docs/RUNNING_AN_ATTESTED_SEAT.md`, "Several
identities in one TD"). When the supervisor exits the VM powers off. There is no getty, no ssh, no shell on any
console: busybox's shell runs `/init`, nothing else (the seats post their own releases).

## Build, and compare

    SEAT_DEPLOYMENT=<name> seat/image/build.sh

on any x86_64 Linux machine with `git`, `python3`, `curl`, `ar`, `tar`, `xz` and `rustup` (no root, no
container). `<name>` is a directory of `deployments/`: the image's description (`image.toml`: the deployments
the TD runs, the identities of each, the session pool they share), the profiles file (`profiles.toml`, each
deployment's seat `attested` with the daemon's `serve` table and the image's `attested` table) and the roots the
RPC providers' certificates must chain to (`rpc-roots/*.der`), all in the measured initrd
(`deployments/README.md`).

**A release is a commit's.** The build exports `${SEAT_COMMIT:-HEAD}` with `git archive` into
`target/src` and builds that and nothing else: the Rust source and this directory's recipe (`rootfs/`,
`cmdline`, `pins.txt`, `deployments/`, the scripts). Uncommitted changes around it are not in the
image, and it refuses to run unless the `build.sh` being run is that commit's own. `inputs.txt` names
the commit. (An earlier recipe took its source from a hand-made archive, which went stale and gave an
image whose seat did not know its own configuration; there is no such archive any more.)

After compiling, the build runs the binary it is about to put into the image over the image's own
description and profiles (`pqtlsn-sol --profiles <stage>/etc/pqtlsn-sol/profiles.toml seat supervise
<stage>/etc/pqtlsn-sol/image.toml --check-image <stage>`, every identity as its boot would read it): a seat that
would refuse its entry at boot, a missing root file, an RPC endpoint with a key written into it, two identities on
one port, or an identity's caps above the image's pool, and there is no image.

It downloads the pins into `target/dl`, installs Rust into its own `target/rustup`, and writes
`target/out/<name>/`:

- `pqtlsn-sol`, `initrd.cpio`, `vmlinuz`, `seat.efi`, and their `SHA256SUMS`;
- `inputs.txt`: the commit, a digest of the source tree and of the recipe, the deployment, what the
  image's configuration pins (the pool; per deployment the program, genesis, RPC hosts, root hashes,
  identities and their ports), `rustc -vV`, the C compiler and the pins;
- `measure.txt` / `measure.json`: `measure.py seat.efi`;
- `gpt.bin`: the first 34 sectors of `mkdisk.py`'s boot disk, whose GPT TDVF measures into RTMR1.

`SEAT_VARIANT=dev` builds the same recipe from the working tree into `target/out-dev/<name>`, for
trying a change before it is committed; its `inputs.txt` names no commit and it is never published.

    seat/image/verify.sh <deployment> <commit>

rebuilds a released image and compares it with `RELEASES.json` (`releases.py check`): the same
`seat.efi`, RTMR2, and RTMR1, computed from the build's `gpt.bin` (the GPT of `mkdisk.py`'s disk)
under the firmware events of every platform not withdrawn; it prints the image hash.

`RELEASES.json` holds the two halves of measurement version 3 (`pqtlsn_attest::binding`):

- **images**, one per deployment and commit: what a rebuild must give, RTMR1, RTMR2, RTMR3,
  MRCONFIGID and MROWNERCONFIG (the last three zero), the image hash
  `SHA-256("pqtlsn/image/v3" || RTMR1 || RTMR2 || RTMR3 || MRCONFIGID || MROWNERCONFIG)`, and the
  quotes of boots of it;
- **platforms**, one per machine type and firmware build seen on real hardware, whatever image it
  ran: MRTD, RTMR0, TDATTRIBUTES, XFAM and the platform hash
  `SHA-256("pqtlsn/platform/v3" || MRTD || RTMR0 || TDATTRIBUTES || XFAM)`, with the boot's quote,
  its event log, Intel's collateral for its PCK platform and the time it was checked at, and
  Google's launch endorsement of the firmware.

A consumer accepts a seat whose image and platform are both listed and whose TCB meets Intel's
floors. `releases.py lint` verifies every entry from its evidence: each quote's PCK chain up to
Intel's SGX Root CA, the QE report and the TD report's signatures (in Python, apart from the Rust
checker), the registers each entry states, each event log replayed to its quote's RTMR0-3, the
collateral's signature, FMSPC and validity at the time named, and Google's launch endorsement: signed under a
certificate that Google's root signed (`gce-cc-tcb-root_1.crt`, fetched once from
`https://pki.goog/cloud_integrity/GCE-cc-tcb-root_1.crt` on 2026-12-12, SHA-256 `e876bc69…6cb0f18c`, pinned in
`releases.py` and `sol/client/src/endorsement.rs`), valid at the time named, its signed TDX measurements including the
MRTD. The TCB status against that collateral is
`pqtlsn-sol measurements follow`'s (`pqtlsn_attest::host::check_quote`). Its tests:

    python3 seat/image/releases_test.py

Two builds of the same tree must print the same `SHA256SUMS`. If they do not, compare the first file
that differs (`pqtlsn` before `initrd.cpio` before `seat.efi`) with `diffoscope`.

What makes the bytes reproducible: pinned inputs; `--locked`; every absolute path rustc or gcc could
embed (the checkout, the cargo home, the target directory, this build's own toolchains) remapped to a
fixed name (`--remap-path-prefix`, `-ffile-prefix-map`); one codegen unit, no debug information,
symbols stripped; the cpio in path order with owner 0, mtime 0, modes by type alone and no
compression; `ukify` run with only the pinned `pefile` on its path.

## Measurements

    seat/image/measure.py seat/image/target/out/seat.efi [--json]

computes from the file alone:

- the UKI's Authenticode SHA-384: what the firmware measures for the application it starts (PCR 4;
  on TDX, into RTMR1);
- the Authenticode SHA-384 of `.linux`: systemd-stub 257 starts the kernel with `LoadImage`, so the
  firmware measures it as well, after the UKI;
- the events systemd-stub extends into PCR 11 (on TDX, RTMR2): for each of `.linux .osrel .cmdline
  .initrd .ucode .splash .dtb .uname .sbat .pcrpkey .profile .dtbauto .hwids` that is present, the
  SHA-384 of its name with the NUL, then of its contents;
- the two events Linux's EFI stub extends into PCR 9: the load options systemd-stub hands it (the
  `.cmdline`, UTF-16LE with its NUL), then the initrd (`.initrd`, padded to 4 bytes);
- PCR 11, PCR 9, and PCR 4 under OVMF folded over those events. `boot-dev.sh` checks all three against
  a vTPM;
- two models of RTMR2: every PCR 8-15 event lands in RTMR2 in the order it happens (the stub's
  sections, then the kernel's). Linux 6.12 measures into the CC protocol only when the TD has no
  TCG2 (vTPM) protocol, while systemd-stub measures into both, so there is one value for a TD without a
  vTPM and one for a TD with one. Both assume TDVF itself extends nothing into PCRs 8-15.

What it does not give is RTMR1, or an RTMR2 anyone has seen. On TDX, PCRs 2-6 share RTMR1, which also
holds TDVF's own events (GPT, boot variables, separators). Those, and which RTMR2 model holds, come from
one TDX boot's event log (CCEL): `eventlog.py rtmr1` and `predict` give RTMR1, the image hash and the
platform hash (MRTD, RTMR0: the firmware and the VM's shape) from the image and a reference boot.

Anything the host puts on the ESP besides this file changes RTMR2: under TDX without Secure Boot,
systemd-stub takes a boot option's command line over the built-in one and measures it into PCR 12,
and it measures add-ons, credentials and system extensions it finds next to the UKI. A seat booted
like that does not match the published image; the host can stop a seat from attesting, not
make another one attest as this one. The stub ignores SMBIOS command-line extras in a confidential VM.

## A development boot (no attestation)

    seat/image/boot-dev.sh

boots `target/out/seat.efi` under KVM with OVMF and swtpm, alone on a FAT disk as
`\EFI\BOOT\BOOTX64.EFI`, with QEMU's user-mode network, and leaves the serial console in
`target/boot/serial.log`. The init prints the vTPM's PCRs 4, 9, 11 and 12: the first three must
equal `measure.py`'s, and PCR 12 must be zero (no command line but the UKI's).

## Still open

- `deployments/mainnet` has no mainnet program id, and the build refuses it until it has one. `devnet-mainnet` names
  the id of the mainnet program's keypair (`8MbybwHz…`), not yet deployed; its mainnet identities run only when the
  host's input has a `mainnet` entry.
- `RELEASES.json` lists the images of `cd508ea`, from before the image's description and its supervisor: no
  image of this recipe is released yet, and each of its images has a new image hash.
- The VM's clock is the host's (kvmclock/RTC); the seat bounds it by chain time (120 s).
