#!/usr/bin/env python3
"""The history of released seat images (RELEASES.json), checked.

    releases.py lint
        every entry is well formed, and every listed measurement is the one its registers give
    releases.py check <deployment> <commit> <build output directory>
        the build in that directory (build.sh's SHA256SUMS, measure.json, inputs.txt) is the released image of
        that deployment and commit: the same seat.efi, the same RTMR2. Exit status 0: the same; 1: it differs;
        2: no such release.

A release:
    {"deployment": "mainnet", "commit": "<40 hex>", "date": "YYYY-MM-DD",
     "seat_efi_sha256": "<64 hex>",      what a rebuild must give
     "rtmr1": "<96 hex>",                the image on mkdisk.py's disk (eventlog.py rtmr1)
     "rtmr2": "<96 hex>",                the image alone (measure.py, a TD with a vTPM)
     "withdrawn": {"date": "...", "reason": "..."},        only when it must no longer be accepted
     "platforms": [                      one per (machine type, firmware build) seen on real hardware
       {"name": "mainnet/c3-standard-4/f21e6b48", "machine_type": "c3-standard-4", "first_seen": "YYYY-MM-DD",
        "mrtd": "<96 hex>", "rtmr0": "<96 hex>", "rtmr3": "<96 hex>", "mrconfigid": "<96 hex>",
        "mrownerconfig": "<96 hex>", "td_attributes": "<16 hex>", "xfam": "<16 hex>",
        "measurement": "<64 hex>",
        "evidence": {"quote": "<file>", "event_log": "<file>", "launch_endorsement": "<file or URL>"},
        "withdrawn": {...}}]}

The measurement is pqtlsn_attest::binding::measurement, version 2:
SHA-256("pqtlsn/measurement/v2" || MRTD || RTMR0 || RTMR1 || RTMR2 || RTMR3 || MRCONFIGID || MROWNERCONFIG ||
TDATTRIBUTES || XFAM). No dependencies beyond Python 3.
"""
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def measurement(release, p):
    parts = [p["mrtd"], p["rtmr0"], release["rtmr1"], release["rtmr2"], p["rtmr3"], p["mrconfigid"], p["mrownerconfig"],
             p["td_attributes"], p["xfam"]]
    return hashlib.sha256(b"pqtlsn/measurement/v2" + b"".join(bytes.fromhex(x) for x in parts)).hexdigest()


def is_hex(x, n):
    return isinstance(x, str) and re.fullmatch(r"[0-9a-f]{%d}" % n, x) is not None


def lint(doc):
    bad = []
    seen = set()
    for r in doc["releases"]:
        tag = f"{r.get('deployment')}@{str(r.get('commit'))[:12]}"
        if (r.get("deployment"), r.get("commit")) in seen:
            bad.append(f"{tag}: listed twice")
        seen.add((r.get("deployment"), r.get("commit")))
        for k, n in [("commit", 40), ("seat_efi_sha256", 64), ("rtmr1", 96), ("rtmr2", 96)]:
            if not is_hex(r.get(k), n):
                bad.append(f"{tag}: {k} is {n} lowercase hex digits")
        if not os.path.isfile(os.path.join(HERE, "deployments", str(r.get("deployment")), "profiles.toml")):
            bad.append(f"{tag}: no such deployment")
        for p in r.get("platforms", []):
            name = p.get("name", "?")
            widths = [("mrtd", 96), ("rtmr0", 96), ("rtmr3", 96), ("mrconfigid", 96), ("mrownerconfig", 96),
                      ("td_attributes", 16), ("xfam", 16), ("measurement", 64)]
            wrong = [k for k, n in widths if not is_hex(p.get(k), n)]
            if wrong:
                bad.append(f"{tag} {name}: {', '.join(wrong)}")
                continue
            if measurement(r, p) != p["measurement"]:
                bad.append(f"{tag} {name}: the registers give {measurement(r, p)}, listed {p['measurement']}")
            if name != f"{r['deployment']}/{p.get('machine_type')}/{p['mrtd'][:8]}":
                bad.append(f"{tag} {name}: a platform is named <deployment>/<machine type>/<first 8 hex of MRTD>")
            ev = p.get("evidence", {})
            for k in ("quote", "event_log", "launch_endorsement"):
                f = ev.get(k, "")
                if not f or not (f.startswith("https://") or os.path.isfile(os.path.join(HERE, f))):
                    bad.append(f"{tag} {name}: evidence.{k} is a file under seat/image or an https URL")
    return bad


def check(doc, deployment, commit, out):
    r = next((r for r in doc["releases"] if r["deployment"] == deployment and r["commit"] == commit), None)
    sums = dict(reversed(l.split()) for l in open(os.path.join(out, "SHA256SUMS")))
    built = {"seat_efi_sha256": sums["seat.efi"], "rtmr2": json.load(open(os.path.join(out, "measure.json")))["rtmr2_model_with_vtpm"]}
    inputs = open(os.path.join(out, "inputs.txt")).read()
    if f"source commit {commit}\n" not in inputs:
        print(f"{out}/inputs.txt does not name commit {commit}: not a release build of it")
        return 1
    print(f"built from {commit}: seat.efi {built['seat_efi_sha256']}  RTMR2 {built['rtmr2']}")
    if r is None:
        print(f"RELEASES.json lists no release of {deployment} at {commit}: nothing to compare with")
        return 2
    diff = [k for k in built if built[k] != r[k]]
    for k in diff:
        print(f"DIFFERENT {k}: built {built[k]}, released {r[k]}")
    if diff:
        return 1
    print("the same as the released image." + (" THIS RELEASE IS WITHDRAWN: " + json.dumps(r["withdrawn"]) if r.get("withdrawn") else ""))
    for p in r.get("platforms", []):
        print(f"  {p['name']}: measurement {p['measurement']}" + ("  WITHDRAWN" if p.get("withdrawn") else ""))
    return 0


def main():
    doc = json.load(open(os.path.join(HERE, "RELEASES.json")))
    if sys.argv[1:] == ["lint"]:
        bad = lint(doc)
        print("\n".join(bad) if bad else f"{len(doc['releases'])} releases, consistent")
        return 1 if bad else 0
    if len(sys.argv) == 5 and sys.argv[1] == "check":
        return check(doc, *sys.argv[2:])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
