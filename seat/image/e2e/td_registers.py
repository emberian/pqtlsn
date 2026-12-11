#!/usr/bin/env python3
"""The TDX measurement registers the TEST platform reports for a seat image booted under OVMF + swtpm
(no TDX here): what the e2e host hands the test quote device through fw_cfg (opt/pqtlsn/test-td),
and the measurement a consumer pins for that boot.

    td_registers.py --measure measure.json --ovmf OVMF_CODE_4M.fd --smp 2 --mem 2048 --issued UNIX \
                    --out test-td.json

How each register is emulated, beside what real TDX puts there:

  MRTD   real: TDX module's hash of the TD firmware's initial pages (TDVF build).
         here: SHA-384 of the OVMF code image QEMU boots: "which firmware".
  RTMR0  real: TDVF's measurement of the VM's configuration (TD HOB, ACPI tables: the machine shape).
         here: one extend of SHA-384 over "pqtlsn-test-td/rtmr0 q35 smp=N mem=M": "which shape".
  RTMR1  real: TDVF's PCR 1-7 events, the UKI and its kernel among them.
         here: measure.py's PCR 4 under OVMF (the UKI's and .linux's Authenticode), which the
         booted vTPM's PCR 4 must equal (the test device checks).
  RTMR2  real: PCR 8-15 events: systemd-stub's sections (and, without a vTPM, the kernel's).
         here: measure.py's "TD with vTPM" model, = PCR 11, which the vTPM's PCR 11 must equal.

  RTMR3, MRCONFIGID, MROWNERCONFIG: zero, as the image leaves RTMR3 and as a host that sets nothing leaves the
         other two. TDATTRIBUTES: SEPT_VE_DISABLE alone. XFAM: the test PKI's (pqtlsn_attest::test_pki::Spec).

measurement = SHA-256("pqtlsn/measurement/v2" || MRTD || RTMR0 || RTMR1 || RTMR2 || RTMR3 || MRCONFIGID ||
MROWNERCONFIG || TDATTRIBUTES || XFAM), as pqtlsn_attest::binding::measurement (version 2).
"""
import argparse
import hashlib
import json


# What pqtlsn_attest::test_pki::Spec::default() puts in a TD report beside the registers above.
TD_ATTRIBUTES = bytes([0, 0, 0, 0x10, 0, 0, 0, 0])
XFAM = bytes([0xE7, 0x02, 0x06, 0, 0, 0, 0, 0])


def measurement(mrtd, rtmr0, rtmr1, rtmr2, td_attributes=TD_ATTRIBUTES):
    zero = b"\0" * 48
    return hashlib.sha256(b"pqtlsn/measurement/v2" + mrtd + rtmr0 + rtmr1 + rtmr2 + zero + zero + zero + td_attributes + XFAM).hexdigest()


def extend(reg, data):
    return hashlib.sha384(reg + hashlib.sha384(data).digest()).digest()


def registers(measure, ovmf, smp, mem):
    mrtd = hashlib.sha384(open(ovmf, "rb").read()).digest()
    rtmr0 = extend(b"\0" * 48, f"pqtlsn-test-td/rtmr0 q35 smp={smp} mem={mem}".encode())
    rtmr1 = bytes.fromhex(measure["pcr4_ovmf_model_sha384"])
    rtmr2 = bytes.fromhex(measure["rtmr2_model_with_vtpm"])
    return mrtd, rtmr0, rtmr1, rtmr2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--measure", required=True)
    ap.add_argument("--ovmf", required=True)
    ap.add_argument("--smp", type=int, required=True)
    ap.add_argument("--mem", type=int, required=True)
    ap.add_argument("--issued", type=int, required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    mrtd, r0, r1, r2 = registers(json.load(open(a.measure)), a.ovmf, a.smp, a.mem)
    m = measurement(mrtd, r0, r1, r2)
    with open(a.out, "w") as f:
        json.dump({"mrtd": mrtd.hex(), "rtmr": [r0.hex(), r1.hex(), r2.hex()], "issued": a.issued}, f)
    print(json.dumps({"measurement": m, "mrtd": mrtd.hex(), "rtmr0": r0.hex(), "rtmr1": r1.hex(), "rtmr2": r2.hex()}))


if __name__ == "__main__":
    main()
