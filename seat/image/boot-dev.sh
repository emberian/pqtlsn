#!/bin/bash
# Boot the built UKI under plain KVM + OVMF, with a software TPM, as a development loop. Nothing here
# is attested (no TDX); it shows the image boots, brings up the network and starts the daemon, and the
# vTPM's PCR 4 and PCR 11 check measure.py's offline digests.
#
#   seat/image/boot-dev.sh [seat.efi]     -> seat/image/target/boot/serial.log
#   (default: the release image of SEAT_DEPLOYMENT, target/out/<deployment>/seat.efi)
#
# Needs qemu-system-x86_64, OVMF (OVMF_CODE_4M.fd / OVMF_VARS_4M.fd), swtpm and /dev/kvm. The UKI
# sits alone on a FAT disk as \EFI\BOOT\BOOTX64.EFI, the way a cloud image's ESP holds it; no boot
# option passes a command line, so the stub uses the one in the UKI.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd -P)"
uki="${1:-$here/target/out/${SEAT_DEPLOYMENT:?name the image: a seat.efi as the argument, or SEAT_DEPLOYMENT for target/out/<deployment>/seat.efi}/seat.efi}"
w="$here/target/boot"
ovmf="${OVMF_DIR:-/usr/share/OVMF}"
rm -rf "$w"
mkdir -p "$w/esp/EFI/BOOT" "$w/tpm"
cp "$uki" "$w/esp/EFI/BOOT/BOOTX64.EFI"
cp "$ovmf/OVMF_VARS_4M.fd" "$w/vars.fd"

swtpm socket --tpm2 --tpmstate dir="$w/tpm" --ctrl type=unixio,path="$w/swtpm.sock" \
  --pid file="$w/swtpm.pid" --log file="$w/swtpm.log" --terminate --daemon
for _ in $(seq 50); do [ -S "$w/swtpm.sock" ] && break; sleep 0.1; done

set +e
timeout 300 qemu-system-x86_64 \
  -machine q35,accel=kvm -cpu host -smp 2 -m 2048 \
  -drive if=pflash,format=raw,unit=0,readonly=on,file="$ovmf/OVMF_CODE_4M.fd" \
  -drive if=pflash,format=raw,unit=1,file="$w/vars.fd" \
  -drive if=none,id=esp,format=raw,readonly=on,file=fat:"$w/esp" -device virtio-blk-pci,drive=esp,bootindex=1 \
  -netdev user,id=n0 -device virtio-net-pci,netdev=n0,romfile= \
  -chardev socket,id=chrtpm,path="$w/swtpm.sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
  -display none -monitor none -serial file:"$w/serial.log" -no-reboot \
  -pidfile "$w/qemu.pid"
rc=$?
set -e
echo "qemu exited with status $rc (124: the 300 s limit)"
# swtpm --terminate ends with qemu's connection; if it did not, stop it by its PID file.
if [ -f "$w/swtpm.pid" ] && kill -0 "$(cat "$w/swtpm.pid")" 2>/dev/null; then
  pid="$(cat "$w/swtpm.pid")"
  if tr '\0' ' ' < "/proc/$pid/cmdline" | grep -q "$w/swtpm.sock"; then kill "$pid"; fi
fi
# The daemon's lines (JSON, one per event), without the firmware's event log.
grep -a -o '{"t":[0-9]*,"ev":.*' "$w/serial.log" | grep -v '"ev":"event_log"' || true
