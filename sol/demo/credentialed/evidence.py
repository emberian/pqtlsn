#!/usr/bin/env python3
"""Evidence for the credentialed-request demonstration (run.sh).

    evidence.py dump RPC OUT PROGRAM ADDR...   every transaction touching PROGRAM or an ADDR, and every
                                               account PROGRAM owns plus each ADDR, as raw bytes in OUT
    evidence.py scan ROOT NAME...              count each needle (the environment variable NAME), raw and
                                               as lowercase hex, in every regular file under ROOT, per
                                               artifact; exits 1 if the first needle is found anywhere

A transaction is written as its wire bytes (`tx-<signature>.bin`) and its log messages (`.log`); an
account as its data (`acct-<address>.bin`). Both needles are read from the environment so that neither
is on this command line. Files are read in overlapping chunks, so a process core of gigabytes is fine.
"""
import base64
import json
import os
import sys
import urllib.request


def rpc(url: str, method: str, params: list):
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        out = json.load(r)
    if "error" in out:
        raise SystemExit(f"{method}: {out['error']}")
    return out["result"]


def dump(url: str, out: str, program: str, addrs: list) -> None:
    os.makedirs(out, exist_ok=True)
    sigs = set()
    for a in [program, *addrs]:
        before = None
        while True:
            opts = {"limit": 1000, "commitment": "confirmed"}
            if before:
                opts["before"] = before
            page = rpc(url, "getSignaturesForAddress", [a, opts])
            sigs.update(s["signature"] for s in page)
            if len(page) < 1000:
                break
            before = page[-1]["signature"]
    for s in sorted(sigs):
        tx = rpc(url, "getTransaction", [s, {"encoding": "base64", "commitment": "confirmed", "maxSupportedTransactionVersion": 1}])
        if tx is None:
            continue
        with open(os.path.join(out, f"tx-{s}.bin"), "wb") as f:
            f.write(base64.b64decode(tx["transaction"][0]))
        with open(os.path.join(out, f"tx-{s}.log"), "w") as f:
            f.write("\n".join((tx.get("meta") or {}).get("logMessages") or []))
    accts = {a["pubkey"]: a["account"] for a in rpc(url, "getProgramAccounts", [program, {"encoding": "base64", "commitment": "confirmed"}])}
    for a in addrs:
        info = rpc(url, "getAccountInfo", [a, {"encoding": "base64", "commitment": "confirmed"}])["value"]
        if info is not None:
            accts[a] = info
    for k, v in accts.items():
        with open(os.path.join(out, f"acct-{k}.bin"), "wb") as f:
            f.write(base64.b64decode(v["data"][0]))
    print(f"dumped {len(sigs)} transactions and {len(accts)} accounts into {out}")


def count(path: str, forms: list) -> int:
    keep = max(len(x) for x in forms) - 1
    n, tail = 0, b""
    with open(path, "rb") as h:
        while chunk := h.read(1 << 24):
            buf = tail + chunk
            # A match wholly inside `tail` was counted with the previous chunk.
            n += sum(buf.count(x) - tail.count(x) for x in forms)
            tail = buf[-keep:] if keep else b""
    return n


def scan(root: str, names: list) -> int:
    needles = {}
    for name in names:
        v = os.environ[name].encode()
        needles[name] = [v, v.hex().encode()]
    per = {}
    files = total = 0
    for d, _, fs in os.walk(root):
        for f in fs:
            p = os.path.join(d, f)
            if not os.path.isfile(p) or os.path.islink(p):
                continue
            size = os.path.getsize(p)
            files += 1
            total += size
            rel = os.path.relpath(p, root)
            group = rel.split(os.sep)[0]
            row = per.setdefault(group, {"files": 0, "bytes": 0, "hits": [], **{n: 0 for n in names}})
            row["files"] += 1
            row["bytes"] += size
            for name, forms in needles.items():
                n = count(p, forms)
                row[name] += n
                if n:
                    row["hits"].append(f"{name} {rel} {n}")
    print(f"{'artifact':<28} {'files':>6} {'bytes':>13} " + " ".join(f"{n:>18}" for n in names))
    for g in sorted(per):
        r = per[g]
        print(f"{g:<28} {r['files']:>6} {r['bytes']:>13} " + " ".join(f"{r[n]:>18}" for n in names))
    print(f"{'total':<28} {files:>6} {total:>13} " + " ".join(f"{sum(r[n] for r in per.values()):>18}" for n in names))
    for g in sorted(per):
        for h in per[g]["hits"]:
            print("  " + h)
    return 1 if any(r[names[0]] for r in per.values()) else 0


if __name__ == "__main__":
    if sys.argv[1] == "dump":
        dump(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:])
    elif sys.argv[1] == "scan":
        sys.exit(scan(sys.argv[2], sys.argv[3:]))
    else:
        sys.exit(__doc__)
