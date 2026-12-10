#!/usr/bin/env python3
"""The digests a measured boot records for a UKI, computed offline from the file alone.

    measure.py seat.efi [--json]

Prints:
- the UKI's Authenticode SHA-384 (and SHA-256): what UEFI firmware measures for the EFI application it
  starts (EV_EFI_BOOT_SERVICES_APPLICATION, PCR 4; on TDX, RTMR1);
- the Authenticode digest of the embedded kernel (.linux): systemd-stub 257 starts the kernel with
  LoadImage, so the firmware measures it too, after the UKI;
- for each section systemd-stub measures, in its order (src/fundamental/uki.c, every unified section
  but .pcrsig), the digest of the section name with its NUL and of its contents (VirtualSize bytes):
  the event pairs systemd-stub extends into PCR 11 (on TDX, RTMR2);
- PCR 11 folded from zero over those events, which is what a vTPM shows when nothing but the stub
  extends PCR 11 (no systemd in the initrd, so nothing does);
- the two events Linux's EFI stub extends into PCR 9 (on TDX, RTMR2), and PCR 9 folded over them;
- two models of RTMR2 (with and without a vTPM in the TD; see the comment in measure());
- PCR 4 folded over the event sequence OVMF uses when it boots one application from a boot option
  (EV_EFI_ACTION "Calling EFI Application from Boot Option", EV_SEPARATOR, the UKI, the kernel). That
  is a model of OVMF under QEMU, for checking this script against a vTPM; Google's TDVF writes its
  own events (GPT, boot variables) into RTMR1, which this file cannot predict.

No dependencies beyond Python 3.
"""
import hashlib
import json
import struct
import sys

STUB_ORDER = [".linux", ".osrel", ".cmdline", ".initrd", ".ucode", ".splash", ".dtb", ".uname", ".sbat",
              # .pcrsig is never measured
              ".pcrpkey", ".profile", ".dtbauto", ".hwids"]


class PE:
    def __init__(self, data):
        self.data = data
        if data[:2] != b"MZ":
            raise ValueError("not a PE file (no MZ)")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("not a PE file (no PE signature)")
        nsec, = struct.unpack_from("<H", data, pe + 6)
        opt_size, = struct.unpack_from("<H", data, pe + 20)
        self.opt = opt = pe + 24
        magic, = struct.unpack_from("<H", data, opt)
        if magic == 0x20B:
            dd = opt + 112
        elif magic == 0x10B:
            dd = opt + 96
        else:
            raise ValueError(f"unknown optional header magic {magic:#x}")
        self.checksum_off = opt + 64
        self.size_of_headers, = struct.unpack_from("<I", data, opt + 60)
        self.ndirs, = struct.unpack_from("<I", data, dd - 4)
        self.cert_dir_off = dd + 4 * 8
        if self.ndirs > 4:
            self.cert_va, self.cert_size = struct.unpack_from("<II", data, self.cert_dir_off)
        else:
            self.cert_va = self.cert_size = 0
        self.sections = []
        sh = opt + opt_size
        for i in range(nsec):
            o = sh + 40 * i
            name = data[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
            vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, o + 8)
            self.sections.append(dict(name=name, vsize=vsize, va=va, rsize=rsize, rptr=rptr))

    def authenticode(self, algo):
        """The PE image hash of the Authenticode spec, as EDK2's Tcg2 measure-boot library computes it."""
        d = self.data
        h = hashlib.new(algo)
        h.update(d[:self.checksum_off])
        if self.ndirs > 4:
            h.update(d[self.checksum_off + 4:self.cert_dir_off])
            h.update(d[self.cert_dir_off + 8:self.size_of_headers])
        else:
            h.update(d[self.checksum_off + 4:self.size_of_headers])
        hashed = self.size_of_headers
        for s in sorted(self.sections, key=lambda s: s["rptr"]):
            if s["rsize"] == 0:
                continue
            h.update(d[s["rptr"]:s["rptr"] + s["rsize"]])
            hashed += s["rsize"]
        if len(d) > hashed:
            end = len(d) - self.cert_size
            if end > hashed:
                h.update(d[hashed:end])
        return h.hexdigest()

    def section(self, name):
        for s in self.sections:
            if s["name"] == name:
                raw = self.data[s["rptr"]:s["rptr"] + min(s["rsize"], s["vsize"])]
                return raw + b"\0" * (s["vsize"] - len(raw))
        return None


def fold(algo, digests):
    size = hashlib.new(algo).digest_size
    pcr = b"\0" * size
    for dg in digests:
        pcr = hashlib.new(algo, pcr + bytes.fromhex(dg)).digest()
    return pcr.hex()


def measure(path):
    data = open(path, "rb").read()
    uki = PE(data)
    out = {"file": path, "file_sha256": hashlib.sha256(data).hexdigest()}
    for algo in ("sha384", "sha256"):
        out[f"authenticode_{algo}"] = uki.authenticode(algo)
    linux = uki.section(".linux")
    if linux is None:
        raise ValueError("no .linux section: not a UKI")
    kernel = PE(linux)
    for algo in ("sha384", "sha256"):
        out[f"linux_authenticode_{algo}"] = kernel.authenticode(algo)
    events = []
    for name in STUB_ORDER:
        body = uki.section(name)
        if body is None:
            continue
        events.append({
            "section": name,
            "size": len(body),
            "name_sha384": hashlib.sha384(name.encode() + b"\0").hexdigest(),
            "data_sha384": hashlib.sha384(body).hexdigest(),
            "name_sha256": hashlib.sha256(name.encode() + b"\0").hexdigest(),
            "data_sha256": hashlib.sha256(body).hexdigest(),
        })
    out["stub_section_events"] = events
    # Linux's EFI stub (6.12) measures, into PCR 9, the load options systemd-stub hands it (the .cmdline,
    # UTF-16LE with its NUL) and then the initrd it is served. That initrd is .initrd padded to 4 bytes
    # only when the stub adds no generated cpio of its own: it adds one for each of .osrel, .pcrpkey and
    # .profile, and for credentials, add-ons and extensions found beside the UKI.
    adds = [n for n in (".osrel", ".pcrpkey", ".profile", ".ucode") if uki.section(n) is not None]
    if adds:
        out["kernel_events"] = None
        out["kernel_events_note"] = f"not predicted: the stub adds cpios for {adds}"
    else:
        cmdline = uki.section(".cmdline")
        opts = (cmdline.decode() + "\0").encode("utf-16-le") if cmdline is not None else None
        initrd = uki.section(".initrd") or b""
        initrd += b"\0" * (-len(initrd) % 4)
        kev = []
        if opts is not None:
            kev.append({"event": "LOADED_IMAGE::LoadOptions",
                        "sha384": hashlib.sha384(opts).hexdigest(), "sha256": hashlib.sha256(opts).hexdigest()})
        if initrd:
            kev.append({"event": "Linux initrd",
                        "sha384": hashlib.sha384(initrd).hexdigest(), "sha256": hashlib.sha256(initrd).hexdigest()})
        out["kernel_events"] = kev
    for algo in ("sha384", "sha256"):
        seq = [d for e in events for d in (e[f"name_{algo}"], e[f"data_{algo}"])]
        out[f"pcr11_{algo}"] = fold(algo, seq)
        action = hashlib.new(algo, b"Calling EFI Application from Boot Option").hexdigest()
        separator = hashlib.new(algo, b"\0\0\0\0").hexdigest()
        out[f"pcr4_ovmf_model_{algo}"] = fold(
            algo, [action, separator, out[f"authenticode_{algo}"], out[f"linux_authenticode_{algo}"]])
        if out["kernel_events"] is not None:
            kseq = [e[algo] for e in out["kernel_events"]]
            out[f"pcr9_{algo}"] = fold(algo, kseq)
            if algo == "sha384":
                # On TDX every PCR 8-15 event lands in RTMR2, in the order it happens: the stub's
                # sections, then the kernel's. Linux 6.12 measures into the CC protocol only when there
                # is no TCG2 (vTPM) protocol; systemd-stub measures into both. Both cases, assuming the
                # firmware itself extends nothing into PCRs 8-15:
                out["rtmr2_model_no_vtpm"] = fold(algo, seq + kseq)
                out["rtmr2_model_with_vtpm"] = fold(algo, seq)
    return out


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    if len(args) != 1:
        sys.exit(__doc__)
    m = measure(args[0])
    if "--json" in sys.argv:
        print(json.dumps(m, indent=1))
        return
    print(f"file sha256                  {m['file_sha256']}")
    print(f"UKI Authenticode sha384      {m['authenticode_sha384']}")
    print(f"UKI Authenticode sha256      {m['authenticode_sha256']}")
    print(f".linux Authenticode sha384   {m['linux_authenticode_sha384']}")
    print(f".linux Authenticode sha256   {m['linux_authenticode_sha256']}")
    print("systemd-stub section events (name digest, then data digest), sha384:")
    for e in m["stub_section_events"]:
        print(f"  {e['section']:<9} {e['size']:>10} B  name {e['name_sha384']}")
        print(f"  {'':<9} {'':>12}  data {e['data_sha384']}")
    print(f"PCR11 sha384 (stub only)     {m['pcr11_sha384']}")
    print(f"PCR11 sha256 (stub only)     {m['pcr11_sha256']}")
    print(f"PCR4 sha384 (OVMF model)     {m['pcr4_ovmf_model_sha384']}")
    print(f"PCR4 sha256 (OVMF model)     {m['pcr4_ovmf_model_sha256']}")
    if m["kernel_events"] is None:
        print(f"kernel PCR 9 events          {m['kernel_events_note']}")
        return
    print("kernel (Linux EFI stub) events, sha384:")
    for e in m["kernel_events"]:
        print(f"  {e['event']:<26} {e['sha384']}")
    print(f"PCR9 sha384                  {m['pcr9_sha384']}")
    print(f"PCR9 sha256                  {m['pcr9_sha256']}")
    print(f"RTMR2 model, TD without vTPM {m['rtmr2_model_no_vtpm']}")
    print(f"RTMR2 model, TD with vTPM    {m['rtmr2_model_with_vtpm']}")


if __name__ == "__main__":
    main()
