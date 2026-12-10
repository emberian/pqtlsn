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
| `.initrd` | uncompressed newc cpio (`mkcpio.py`): `/init`, `/bin/busybox` (Debian `busybox-static` 1.37.0), `/usr/bin/pqtlsn`, `/etc/pqtlsn-seat.json`, `/etc/udhcpc.script`, `/etc/hosts`, the modules |
| `.cmdline` | `cmdline`: `console=ttyS0,115200 random.trust_cpu=on random.trust_bootloader=off panic=0` |
| `.uname` | the kernel's release string |
| no `.osrel` | systemd-stub would pass it to the kernel as a second, generated cpio, and the initrd the kernel measures would no longer be `.initrd` alone |
| `pqtlsn` | this tree, `cargo build --locked --release -p pqtlsn-cli --target x86_64-unknown-linux-musl`, Rust 1.99.1, C (aws-lc-sys) and link by Bootlin's `x86-64--musl--stable-2026.08-1` |

Every outside input and its SHA-256 is in `pins.txt`. The TLS roots are compiled into `pqtlsn`
(`webpki-roots`, pinned by `Cargo.lock`); the image has no CA bundle because nothing reads one.

`/init` mounts proc, sysfs, devtmpfs and configfs, turns SysRq off, loads the modules, mounts tmpfs on
`/var/lib/pqtlsn-seat` (the seat's journal and releases, guest memory only) and `/tmp`, takes a DHCP
lease on the first interface that answers (busybox `udhcpc`, which stays to renew it), prints the clock
and, if a TPM is present, its PCRs 4, 9, 11 and 12, then runs `pqtlsn notary-daemon --config
/etc/pqtlsn-seat.json`. When the daemon exits the VM powers off. There is no getty, no ssh, no shell on
any console: busybox's shell runs `/init` and the `release_cmd`, nothing else.

## Build, and compare

    seat/image/build.sh

on any x86_64 Linux machine with `python3`, `curl`, `ar`, `tar`, `xz` and `rustup` (no root, no
container). It downloads the pins into `seat/image/target/dl`, installs Rust into its own
`seat/image/target/rustup`, and writes `seat/image/target/out/`:

- `pqtlsn`, `initrd.cpio`, `vmlinuz`, `seat.efi`, and their `SHA256SUMS`;
- `inputs.txt`: a digest of the source tree it built (`Cargo.toml Cargo.lock crates third_party
  seat/image`), `rustc -vV`, the C compiler and the pins;
- `measure.txt` / `measure.json`: `measure.py seat.efi`.

A published image is built from a commit, not from a working tree: export it first,

    git archive -o seat/image/src.tar HEAD Cargo.toml Cargo.lock crates third_party seat/wasm
    git rev-parse HEAD > seat/image/src.commit

and `build.sh` builds `pqtlsn` from that export (unpacked under `target/src`) instead of the checkout
around it; `inputs.txt` then names the commit. The image's own files (`rootfs/`, `cmdline`,
`pins.txt`, the scripts) are always this directory's.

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
one TDX boot's event log (CCEL). With MRTD and RTMR0 (the firmware and the VM's shape) they make the
published tuple.

Anything the host puts on the ESP besides this file changes RTMR2: under TDX without Secure Boot,
systemd-stub takes a boot option's command line over the built-in one and measures it into PCR 12,
and it measures add-ons, credentials and system extensions it finds next to the UKI. A seat booted
like that does not match the published measurement; the host can stop a seat from attesting, not
make another one attest as this one. The stub ignores SMBIOS command-line extras in a confidential VM.

## A development boot (no attestation)

    seat/image/boot-dev.sh

boots `target/out/seat.efi` under KVM with OVMF and swtpm, alone on a FAT disk as
`\EFI\BOOT\BOOTX64.EFI`, with QEMU's user-mode network, and leaves the serial console in
`target/boot/serial.log`. The init prints the vTPM's PCRs 4, 9, 11 and 12: the first three must
equal `measure.py`'s, and PCR 12 must be zero (no command line but the UKI's).

## Still open

- The configuration in `rootfs/etc/pqtlsn-seat.json` has placeholders (RPC endpoints, program, owner,
  `release_cmd`). Its `identity` is `{"ephemeral": true}`, which the daemon does not read yet: until
  it does, the daemon stops at the identity with an error.
- `release_cmd` runs `pqtlsn-sol` in the seat's own design; the image does not contain it.
- The VM's clock is the host's (kvmclock/RTC); certificate validity is checked against it.
