"""Per-phase table of seat runs (seat/run.mjs result.json files): median wall ms per phase, session,
peak WASM memory, link bytes.  python3 seat/summarize.py <run dir>... """
import json, sys, statistics
runs = [json.load(open(f"{d}/result.json")) for d in sys.argv[1:]]
names, rows = [], {}
for r in runs:
    for e in r["events"]:
        if e.get("event") == "phase":
            if e["name"] not in names: names.append(e["name"])
            rows.setdefault(e["name"], []).append(e["wall_ms"])
med = lambda v: statistics.median(v)
for n in names: print(f"{n:<18} {med(rows[n]):>9.1f}  {rows[n]}")
s = [r["seat"] for r in runs]
print("session_ms", med([x["session_ms"] for x in s]), [x["session_ms"] for x in s])
print("peak_mem_MB", max(x["wasm_memory_bytes"] for x in s) / 2**20, "up", s[0]["link_sent_bytes"], "down", s[0]["link_recv_bytes"])
print("jorts_keygen_ms", [x["jorts_keygen_ms"] for x in s], "signed", [x.get("signed") for x in s], "verify", [r.get("verify_exit") for r in runs])
