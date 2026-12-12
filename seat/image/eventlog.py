#!/usr/bin/env python3
"""A TD's event log (the ACPI CCEL log a seat prints at boot, `"ev":"event_log"`), replayed into the registers its
quote reports, and the RTMR1 a GCP TDX boot of a seat image will report, predicted from the image alone.

    eventlog.py log  <ccel.bin | serial.log> [--quote quote.bin]
        every event (register, type, SHA-384, description), then RTMR0..3 folded from the log; with --quote, each
        compared with the quote's register (exit status 1 on any difference)
    eventlog.py predict <quote.bin> <ccel.bin | serial.log> <gpt.bin> <measure.json>
        the image and platform hashes (measurement version 3, pqtlsn_attest::binding) of the image measure.json
        describes, booted on the host and shape that made the reference quote and log:
          image    = SHA-256("pqtlsn/image/v3" || RTMR1 || RTMR2 || RTMR3 || MRCONFIGID || MROWNERCONFIG), RTMR1 as
                     `rtmr1` below, RTMR2 measure.py's model of a TD with a vTPM (GCP's TDX VMs have one: the Linux
                     EFI stub's PCR 9 events then go to the vTPM only), RTMR3, MRCONFIGID and MROWNERCONFIG zero (a
                     seat never extends RTMR3 and is launched with both zero);
          platform = SHA-256("pqtlsn/platform/v3" || MRTD || RTMR0 || TDATTRIBUTES || XFAM), from the reference boot:
                     RTMR0 replayed from the log (firmware, shape, boot variables: none of it the image's), the rest
                     as its quote reports them. Exit status 1 when the log does not replay to the quote's RTMR0.
    eventlog.py rtmr1 <ccel.bin | serial.log> <gpt.bin> <measure.json>
        RTMR1 for the image measure.json describes, booted from the disk whose first 34 sectors are gpt.bin, under
        the firmware that wrote the reference log: the firmware's own RTMR1 events (EFI_ACTION "Calling EFI
        Application from Boot Option", the separator, the two ExitBootServices actions) taken from that log, the
        GPT event computed from gpt.bin, the UKI's and the kernel's Authenticode SHA-384 from measure.py

A serial log is searched for the seat's `event_log` line. In a CCEL log the register index is MR index: 1 = RTMR0,
2 = RTMR1, 3 = RTMR2, 4 = RTMR3. No dependencies beyond Python 3.
"""
import hashlib
import json
import struct
import sys

TYPES = {0x3: "NO_ACTION", 0x4: "SEPARATOR", 0x5: "ACTION", 0xA: "NONHOST_INFO", 0xD: "IPL",
         0x80000001: "EFI_VARIABLE_DRIVER_CONFIG", 0x80000002: "EFI_VARIABLE_BOOT",
         0x80000003: "EFI_BOOT_SERVICES_APPLICATION", 0x80000006: "EFI_GPT_EVENT", 0x80000007: "EFI_ACTION",
         0x8000000A: "EFI_PLATFORM_FIRMWARE_BLOB2", 0x8000000B: "EFI_HANDOFF_TABLES2", 0x800000E0: "EFI_VARIABLE_AUTHORITY"}
ALGS = {0x4: ("sha1", 20), 0xB: ("sha256", 32), 0xC: ("sha384", 48), 0xD: ("sha512", 64)}


def read_log(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] == b"\x01\x00\x00\x00":
        return data
    for line in data.decode("latin1").splitlines():
        line = line.strip()
        if line.startswith("{") and '"event_log"' in line:
            return bytes.fromhex(json.loads(line)["ccel"])
    raise ValueError(f"{path}: neither a CCEL log nor a serial log with an event_log line")


def events(log):
    """(register, type, {alg: digest}, data) for each event after the spec-id header. ValueError for a log that
    does not parse."""
    try:
        return _events(log)
    except (struct.error, KeyError) as e:
        raise ValueError(f"the log does not parse: {e!r}") from None


def _events(log):
    off = 32 + struct.unpack_from("<I", log, 28)[0]
    out = []
    while off + 12 <= len(log):
        reg, typ, count = struct.unpack_from("<III", log, off)
        if reg == 0xFFFFFFFF or count == 0 or count > len(ALGS):
            break
        o, digests = off + 12, {}
        for _ in range(count):
            name, size = ALGS[struct.unpack_from("<H", log, o)[0]]
            digests[name] = log[o + 2:o + 2 + size]
            o += 2 + size
        size = struct.unpack_from("<I", log, o)[0]
        if o + 4 + size > len(log):
            raise ValueError(f"event at offset {off} runs past the log: the log was cut")
        out.append((reg, typ, digests, log[o + 4:o + 4 + size]))
        off = o + 4 + size
    return out


def image_hash(rtmr1, rtmr2, rtmr3, mrconfigid, mrownerconfig):
    """pqtlsn_attest::binding::image (measurement version 3): what the image's build fixes."""
    return hashlib.sha256(b"pqtlsn/image/v3" + rtmr1 + rtmr2 + rtmr3 + mrconfigid + mrownerconfig).digest()


def platform_hash(mrtd, rtmr0, td_attributes, xfam):
    """pqtlsn_attest::binding::platform (measurement version 3): what the image runs on."""
    return hashlib.sha256(b"pqtlsn/platform/v3" + mrtd + rtmr0 + td_attributes + xfam).digest()


def fold(digests):
    r = bytes(48)
    for d in digests:
        r = hashlib.sha384(r + d).digest()
    return r


def replay(evs):
    return [fold(d["sha384"] for reg, typ, d, _ in evs if reg == i + 1 and typ != 0x3) for i in range(4)]


def describe(typ, data):
    if typ in (0x80000001, 0x80000002, 0x800000E0) and len(data) >= 32:
        n = struct.unpack_from("<Q", data, 16)[0]
        return data[32:32 + 2 * n].decode("utf-16le", "replace")
    text = data[:60]
    if text and all(32 <= c < 127 or c == 0 for c in text):
        return text.rstrip(b"\0").decode()
    if all(c == 0 or 32 <= c < 127 for c in data[::2][:30]) and data[1:2] == b"\0":
        return data.decode("utf-16le", "replace").rstrip("\0")
    return f"{len(data)} B"


def quote_registers(path):
    q = open(path, "rb").read()
    td = 48 if q[0] == 4 else 54  # v4: TD report after the header; v5: after its type and size
    return [q[td + 328 + 48 * i:td + 376 + 48 * i] for i in range(4)]


def cmd_log(argv):
    evs = events(read_log(argv[0]))
    for i, (reg, typ, d, data) in enumerate(evs):
        print(f"{i:3} RTMR{reg - 1 if reg else '-'} {TYPES.get(typ, hex(typ)):30} {d['sha384'].hex()[:24]}  {describe(typ, data)}")
    regs = replay(evs)
    bad = False
    quoted = quote_registers(argv[argv.index("--quote") + 1]) if "--quote" in argv else None
    for i, r in enumerate(regs):
        mark = ""
        if quoted:
            mark = "  = quote" if quoted[i] == r else f"  != quote {quoted[i].hex()}"
            bad |= quoted[i] != r
        print(f"RTMR{i} {r.hex()}{mark}")
    sys.exit(1 if bad else 0)


def predicted_rtmr1(evs, gpt, m):
    fixed = {data: d["sha384"] for reg, typ, d, data in evs if reg == 2 and typ in (0x4, 0x80000007)}
    header = gpt[512:512 + 92]
    count, size = struct.unpack_from("<II", header, 80)
    entries = [gpt[1024 + i * size:1024 + (i + 1) * size] for i in range(count)]
    used = [e for e in entries if any(e[:16])]
    gpt_event = header + struct.pack("<Q", len(used)) + b"".join(used)
    seq = [fixed[b"Calling EFI Application from Boot Option"], fixed[b"\0\0\0\0"], hashlib.sha384(gpt_event).digest(),
           bytes.fromhex(m["authenticode_sha384"]), bytes.fromhex(m["linux_authenticode_sha384"]),
           fixed[b"Exit Boot Services Invocation"], fixed[b"Exit Boot Services Returned with Success"]]
    return fold(seq)


def cmd_rtmr1(argv):
    print(f"RTMR1 {predicted_rtmr1(events(read_log(argv[0])), open(argv[1], 'rb').read(), json.load(open(argv[2]))).hex()}")


def cmd_predict(argv):
    q = open(argv[0], "rb").read()
    td = 48 if q[0] == 4 else 54
    f = lambda at, n: q[td + at:td + at + n]  # noqa: E731  (offsets: sol/attest/src/quote.rs, td::)
    evs = events(read_log(argv[1]))
    m = json.load(open(argv[3]))
    zero = bytes(48)
    image = [("RTMR1", predicted_rtmr1(evs, open(argv[2], "rb").read(), m)), ("RTMR2", bytes.fromhex(m["rtmr2_model_with_vtpm"])),
             ("RTMR3", zero), ("MRCONFIGID", zero), ("MROWNERCONFIG", zero)]
    platform = [("MRTD", f(136, 48)), ("RTMR0", replay(evs)[0]), ("TDATTRIBUTES", f(120, 8)), ("XFAM", f(128, 8))]
    for name, r in image + platform:
        print(f"{name:13} {r.hex()}")
    print(f"image    {image_hash(*(r for _, r in image)).hex()}")
    print(f"platform {platform_hash(*(r for _, r in platform)).hex()}")
    if platform[1][1] != f(328, 48):
        print(f"the log replays to RTMR0 {platform[1][1].hex()}, the quote reports {f(328, 48).hex()}: not the log of that boot")
        sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in ("log", "rtmr1", "predict"):
        sys.exit(__doc__)
    try:
        {"log": cmd_log, "rtmr1": cmd_rtmr1, "predict": cmd_predict}[sys.argv[1]](sys.argv[2:])
    except ValueError as e:
        sys.exit(str(e))
