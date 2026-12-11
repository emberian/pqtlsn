#!/usr/bin/env python3
"""The seat's boot disk for a cloud image import: a 4 GiB raw disk whose only partition, an EFI system partition,
holds seat.efi as \\EFI\\BOOT\\BOOTX64.EFI, with a fixed GPT (fixed GUIDs, fixed geometry).

    mkdisk.py seat.efi disk.raw [--gpt-only gpt.bin]

The GPT is measured: TDVF extends RTMR1 with an EFI_GPT_EVENT of the boot disk's GPT header and partition entries,
so a disk made any other way (another tool, size, GUID or partition) gives another RTMR1 and another measurement.
This one is byte for byte the GPT `sgdisk -U 7071746c-736e-5345-4154-000000000001 -n 1:2048:+128M -t 1:ef00
-u 1:7071746c-736e-5345-4154-000000000002 -c 1:ESP` writes on a 4 GiB disk, the disk the GCP measurements of
2026-12-10 booted (docs/RUNNING_AN_ATTESTED_SEAT.md). `eventlog.py rtmr1` predicts RTMR1 from `--gpt-only`'s output.

The file system is not measured (only the UKI's Authenticode is): it is made with `mkfs.vfat` and filled with
`mcopy` (dosfstools, mtools). It must be a FAT32 that firmware reads as one: a FAT's type is decided by its number
of clusters, and FAT32 needs at least 65,525, so on this 128 MiB partition a cluster is one sector (mkfs.vfat's
default, 8 sectors, gives 32,768 clusters, which TDVF reads as FAT16 and finds no BOOTX64.EFI). The count is
checked after formatting. Then, for Google Cloud: `tar --format=oldgnu -Sczf disk.tar.gz disk.raw`.
"""
import os
import struct
import subprocess
import sys
import uuid
import zlib

SECTOR = 512
DISK_SECTORS = 4 * 1024 * 1024 * 1024 // SECTOR
PART_FIRST, PART_LAST = 2048, 2048 + 128 * 1024 * 1024 // SECTOR - 1
DISK_GUID = uuid.UUID("7071746c-736e-5345-4154-000000000001")
PART_GUID = uuid.UUID("7071746c-736e-5345-4154-000000000002")
ESP_TYPE = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
ENTRIES, ENTRY_SIZE = 128, 128


def entries():
    e = ESP_TYPE.bytes_le + PART_GUID.bytes_le + struct.pack("<QQQ", PART_FIRST, PART_LAST, 0) + "ESP".encode("utf-16le").ljust(72, b"\0")
    return e + bytes(ENTRY_SIZE * (ENTRIES - 1))


def header(my_lba, alt_lba, entries_lba, table):
    h = struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x00010000, 92, 0, 0, my_lba, alt_lba, 34, DISK_SECTORS - 34,
                    DISK_GUID.bytes_le, entries_lba, ENTRIES, ENTRY_SIZE, zlib.crc32(table))
    h = h[:16] + struct.pack("<I", zlib.crc32(h)) + h[20:]
    return h.ljust(SECTOR, b"\0")


def protective_mbr():
    part = struct.pack("<B3sB3sII", 0, b"\x00\x02\x00", 0xEE, b"\xff\xff\xff", 1, min(DISK_SECTORS - 1, 0xFFFFFFFF))
    return bytes(446) + part + bytes(48) + b"\x55\xaa"


def gpt():
    """The first 34 sectors (protective MBR, primary header, entries) and the last 33 (entries, backup header)."""
    t = entries()
    primary = protective_mbr() + header(1, DISK_SECTORS - 1, 2, t) + t
    backup = t + header(DISK_SECTORS - 1, 1, DISK_SECTORS - 33, t)
    return primary, backup


def fat32_clusters(path, at):
    """The number of data clusters of the FAT32 file system at byte `at` of `path` (its BPB)."""
    with open(path, "rb") as f:
        f.seek(at)
        b = f.read(SECTOR)
    per_sector, per_cluster, reserved, fats = struct.unpack_from("<HBHB", b, 11)
    total = struct.unpack_from("<H", b, 19)[0] or struct.unpack_from("<I", b, 32)[0]
    fat_size = struct.unpack_from("<I", b, 36)[0]
    return (total - reserved - fats * fat_size) // per_cluster


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    efi, out = sys.argv[1], sys.argv[2]
    primary, backup = gpt()
    if "--gpt-only" in sys.argv:
        open(sys.argv[sys.argv.index("--gpt-only") + 1], "wb").write(primary)
    tmp = out + ".tmp"
    with open(tmp, "wb") as f:
        f.truncate(DISK_SECTORS * SECTOR)
        f.write(primary)
        f.seek((DISK_SECTORS - 33) * SECTOR)
        f.write(backup)
    blocks = (PART_LAST - PART_FIRST + 1) * SECTOR // 1024
    subprocess.run(["mkfs.vfat", "-F", "32", "-s", "1", "-i", "50515453", "-n", "SEATESP", "--offset", str(PART_FIRST), tmp, str(blocks)],
                   check=True, stdout=subprocess.DEVNULL)
    n = fat32_clusters(tmp, PART_FIRST * SECTOR)
    if n < 65525:
        sys.exit(f"{tmp}: a FAT32 of {n} clusters, which firmware reads as FAT16 (FAT32 needs at least 65,525)")
    img = f"{tmp}@@{PART_FIRST * SECTOR}"
    for d in ("::/EFI", "::/EFI/BOOT"):
        subprocess.run(["mmd", "-i", img, d], check=True)
    subprocess.run(["mcopy", "-i", img, efi, "::/EFI/BOOT/BOOTX64.EFI"], check=True)
    os.replace(tmp, out)
    print(f"{out}: {DISK_SECTORS * SECTOR} bytes, ESP sectors {PART_FIRST}..{PART_LAST}")


if __name__ == "__main__":
    main()
