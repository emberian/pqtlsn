#!/usr/bin/env python3
"""The attested seat end to end, with our own keys: the TEST seat image under QEMU (OVMF + swtpm, no
TDX), a local validator (`pqtlsn-sol local up`) running the program built with `attest-test-root`, TLS RPC providers on
distinct names with certificates from a test CA the image pins, test-PKI collateral, a real prover
session against a real server, a consumer program that accepts the answer by image and platform, and the
refusals, the hostile host's among them. README.md beside this file says what each case shows.

    seat/image/e2e/e2e.py --dir W [--cases all|main,binding,...]

Run on x86_64 Linux with KVM (persvati: under swarm-build, through ~/tools/pqtlsn/pqtlsn-remote).
Every process it starts has a PID file under W/pids and is stopped by it; W is its own scratch.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
HOME = os.path.expanduser("~")
AGAVE = os.environ.get("AGAVE", "/home/ember/mdpool/pqtlsn/tools/agave-4.5.0-rc.1/solana-release/bin")
# The mint the attest-test-root build pins (it refuses mainnet's, which a test build must never
# take): the devnet test mint, as ci.yml's test-root build; `local up --mint` places it.
TEST_MINT = "BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB"
SBF = os.environ.get("CARGO_BUILD_SBF", f"{HOME}/.local/share/solana/install/active_release/bin/cargo-build-sbf")
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(REPO, "target"))
SOL_TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(REPO, "sol", "target"))
OVMF = os.environ.get("OVMF_DIR", "/usr/share/OVMF")

# `local up` derives the validator's other ports from its RPC port (up to +1001). E2E_PORT_OFFSET moves
# the validators' and the providers' ports together, so two runs can share a machine (seats: E2E_SEAT_PORT).
PORT_OFFSET = int(os.environ.get("E2E_PORT_OFFSET", "0"))
RPC_PORT, FORK_RPC_PORT = 38899 + PORT_OFFSET, 48899 + PORT_OFFSET
PROXIES = [("rpc-a.pqtlsn.test", 18443 + PORT_OFFSET), ("rpc-b.pqtlsn.test", 18444 + PORT_OFFSET), ("rpc-c.pqtlsn.test", 18445 + PORT_OFFSET)]
# `--providers 1`: the image names ONE provider and its endpoint takes the provider's key from the
# host (`{rpc_key}`), the shape of the mainnet seat. The provider refuses any call without the key.
RPC_KEY = "e2e-Key_0123456789abcdef"
# The port a seat listens on inside its TD, and the first host port forwarded to a seat (seat k of
# a run at HOST_PORT + k): another seat on the same host may hold 47910 (E2E_SEAT_PORT moves them).
# The image runs two deployments (`image.toml`): `e2e`, the seat every case uses, on SEAT_PORT, and
# `e2e-b` on SEAT_PORT_B, which runs only when the host's input names it (the `twoseat` case).
SEAT_PORT = 47910
SEAT_PORT_B = 47920
DEPLOYMENTS = ["e2e", "e2e-b"]
HOST_PORT = int(os.environ.get("E2E_SEAT_PORT", SEAT_PORT))
URL, POINTER, SERVER = "https://api.kraken.com/0/public/Time", "/result/unixtime", "api.kraken.com"
SHAPE = {"smp": 2, "mem": 4096}
OTHER_SHAPE = {"smp": 4, "mem": 4096}
SYSTEM = "11111111111111111111111111111111"

W = None
REPORT = {"cases": {}}


def log(msg):
    line = f"[e2e {time.strftime('%H:%M:%S')}] {msg}"
    print(line, file=sys.stderr, flush=True)
    with open(os.path.join(W, "transcript.log"), "a") as f:
        f.write(line + "\n")


def env():
    e = dict(os.environ)
    e["PATH"] = f"{AGAVE}:{os.path.dirname(SBF)}:{e['PATH']}"
    # Every pqtlsn-sol this run starts reads and writes this run's profiles and keys only.
    e["PQTLSN_SOL_HOME"] = os.path.join(W, "home")
    for k in ("PQTLSN_SOL_PROFILE", "PQTLSN_SOL_PROFILES"):
        e.pop(k, None)
    return e


def sh(name, args, cwd=None, check=True, extra_env=None, timeout=3600):
    e = env()
    if extra_env:
        e.update(extra_env)
    t = time.time()
    p = subprocess.run(args, cwd=cwd or W, env=e, capture_output=True, text=True, timeout=timeout)
    out = p.stdout + p.stderr
    with open(os.path.join(W, "logs", f"{name}.log"), "a") as f:
        f.write(f"$ {' '.join(args)}\n{out}\n[exit {p.returncode}, {time.time() - t:.1f} s]\n")
    if check and p.returncode != 0:
        raise RuntimeError(f"{name} failed ({p.returncode}):\n{out[-4000:]}")
    return p.stdout if check else (p.returncode, out)


def bg(name, args, cwd=None):
    """A detached process with its PID file; stopped by stop(name)."""
    out = open(os.path.join(W, "logs", f"{name}.out"), "a")
    e = env()
    p = subprocess.Popen(args, cwd=cwd or W, env=e, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
    with open(os.path.join(W, "pids", f"{name}.pid"), "w") as f:
        f.write(str(p.pid))
    return p


def stop(name):
    """Stop the process `name`'s PID file names, if it is still ours (its command line names this
    run's scratch directory W: a PID the system reused is never signalled), and remove the file
    once it has exited. A process still running 5 s after SIGTERM is an error, its PID file kept."""
    pf = os.path.join(W, "pids", f"{name}.pid")
    # A process may remove its own PID file as it exits (swtpm --terminate does when its QEMU goes),
    # so the file can vanish at any point here.
    try:
        pid = int(open(pf).read().strip() or 0)
    except FileNotFoundError:
        return

    def ours():
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")
        except OSError:
            return False
        return bool(pid) and W in cmd

    if ours():
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        for _ in range(50):
            try:
                os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                pass
            if not ours():
                break
            time.sleep(0.1)
        if ours():
            raise RuntimeError(f"{name} (PID {pid}) is still running 5 s after SIGTERM; its PID file {pf} is kept")
    try:
        os.unlink(pf)
    except FileNotFoundError:
        pass


def wait_for(f, secs, what):
    end = time.time() + secs
    while time.time() < end:
        v = f()
        if v:
            return v
        time.sleep(0.5)
    raise RuntimeError(f"timed out after {secs} s: {what}")


def bins():
    return {
        "pqtlsn": os.path.join(TARGET, "release", "pqtlsn"),
        "sol": os.path.join(SOL_TARGET, "release", "pqtlsn-sol"),
        "hostile_seat": os.path.join(SOL_TARGET, "release", "examples", "hostile_seat"),
        "collateral": os.path.join(SOL_TARGET, "release", "examples", "test_collateral"),
    }


# --- Preparation ---------------------------------------------------------------------------------


TEST_ROOT_PROGRAM = "2R28yRKkPJYvzmhcDJ9QNURxy2Z4RMsMEpuZ4fRku7pL"


def keys():
    os.makedirs(os.path.join(W, "keys"), exist_ok=True)
    for k in ["payer", "owner", "seatpayer", "prover", "other-owner"]:
        f = os.path.join(W, "keys", f"{k}.json")
        if not os.path.exists(f):
            sh("keygen", [f"{AGAVE}/solana-keygen", "new", "--no-bip39-passphrase", "-so", f])
        REPORT[k] = sh("pubkey", [f"{AGAVE}/solana-keygen", "pubkey", f]).strip()
    # A program built with `attest-test-root` runs at one address only, which nobody holds a key for
    # (pqtlsn_sol_wire::cluster::TEST_ROOT_PROGRAM): a validator started here loads it there
    # (--bpf-program); it can be deployed on no cluster.
    REPORT["program"] = TEST_ROOT_PROGRAM


def ca():
    """The test CA the image pins, a leaf per RPC name, and a rogue CA the seat does not pin."""
    # Made afresh each run: the clock case relies on the certificates' notBefore being now.
    d = os.path.join(W, "ca")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)

    def o(*a):
        sh("openssl", ["openssl", *a], cwd=d)

    for ca_name in ["test-ca", "rogue-ca"]:
        o("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", f"{ca_name}.key",
          "-out", f"{ca_name}.pem", "-days", "365", "-subj", f"/CN=pqtlsn e2e {ca_name}",
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    o("x509", "-in", "test-ca.pem", "-outform", "DER", "-out", "test-ca.der")
    for host, _ in PROXIES:
        for ca_name, tag in [("test-ca", "leaf"), ("rogue-ca", "rogue")]:
            o("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", f"{host}.{tag}.key",
              "-out", f"{host}.{tag}.csr", "-subj", f"/CN={host}")
            with open(os.path.join(d, f"{host}.ext"), "w") as f:
                f.write(f"subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n")
            o("x509", "-req", "-in", f"{host}.{tag}.csr", "-CA", f"{ca_name}.pem", "-CAkey", f"{ca_name}.key", "-CAcreateserial",
              "-out", f"{host}.{tag}.pem", "-days", "30", "-extfile", f"{host}.ext")


def build_host():
    sh("build-pqtlsn", ["cargo", "build", "--release", "-p", "pqtlsn-cli", "--bin", "pqtlsn"], cwd=REPO, extra_env={"CARGO_TARGET_DIR": TARGET})
    e = {"CARGO_TARGET_DIR": SOL_TARGET}
    sh("build-collateral", ["cargo", "build", "--release", "--manifest-path", "sol/Cargo.toml", "-p", "pqtlsn-attest", "--example", "test_collateral"],
       cwd=REPO, extra_env=e)
    sh("build-pqtlsn-sol", ["cargo", "build", "--release", "--manifest-path", "sol/Cargo.toml", "-p", "pqtlsn-sol-client", "--bin", "pqtlsn-sol",
                            "--example", "hostile_seat"], cwd=REPO, extra_env=e)


def build_sbf():
    """The program built with `attest-test-root` (runs at TEST_ROOT_PROGRAM only) for the test mint
    TEST_MINT (which `local up --mint` places; the builders' wallet stays the default build's), and
    the consumer built for that base program (SOL_PQTLSN_BASE_PROGRAM). The consumer's id is its
    keypair's, written beside it."""
    out = os.path.join(W, "bin")
    os.makedirs(out, exist_ok=True)
    e = {"CARGO_TARGET_DIR": os.path.join(W, "sbf-target")}
    sh("build-sbf-program", [SBF, "--manifest-path", "sol/program/Cargo.toml", "--sbf-out-dir", out, "--arch", "v3", "--features", "attest-test-root",
                             "--", "--ignore-rust-version"], cwd=REPO, extra_env={**e, "SOL_PQTLSN_DREGG_MINT": TEST_MINT})
    sh("build-sbf-consumer", [SBF, "--manifest-path", "sol/consumer/Cargo.toml", "--sbf-out-dir", out, "--arch", "v3", "--", "--ignore-rust-version"],
       cwd=REPO, extra_env={**e, "SOL_PQTLSN_BASE_PROGRAM": TEST_ROOT_PROGRAM})


def validator(name, rpc, warp_slot=None):
    """`pqtlsn-sol local up` as profile `name`: a fresh validator (its other ports follow from `rpc`)
    with the program at TEST_ROOT_PROGRAM, the consumer (upgradeable, the payer its authority), a
    DREGG mint, the payer's and the consumer's DREGG accounts; no seat; its ledger starting at
    `warp_slot` if given. `local down` stops it."""
    warp = ["--warp-slot", str(warp_slot)] if warp_slot is not None else []
    out = json.loads(sh(f"local-up-{name}", [bins()["sol"], "--profile", name, "--keypair", kp("payer"), "--json", "local", "up", "--rpc-port", str(rpc),
                                            "--programs", os.path.join(W, "bin"), "--base-so", os.path.join(W, "bin", "pqtlsn_sol_program.so"),
                                            "--base-id", REPORT["program"], "--mint", TEST_MINT, "--dregg-for", REPORT["consumer_pda"], "--no-seat", *warp]))
    url = out["rpc"]
    if out["programs"].get("consumer") != REPORT["consumer"]:
        raise RuntimeError(f"local up deployed the consumer at {out['programs'].get('consumer')}, not {REPORT['consumer']}")
    for k in ["owner", "seatpayer", "prover", "other-owner"]:
        sh("airdrop", [f"{AGAVE}/solana", "-u", url, "airdrop", "100", kp(k)])
    genesis = sh("genesis", [f"{AGAVE}/solana", "-u", url, "genesis-hash"]).strip()
    return url, genesis, out["dregg_for"][0]["token"], out["token"]


def validator_down(name):
    sh(f"local-down-{name}", [bins()["sol"], "--profile", name, "local", "down"], check=False)


def toml_value(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v)
    if isinstance(v, list):
        return "[" + ", ".join(toml_value(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{ " + ", ".join(f"{k} = {toml_value(x)}" for k, x in v.items()) + " }"
    raise TypeError(v)


def toml(tables):
    """A TOML document of `{"a.b": {key: value}}` tables (values: strings, numbers, lists, inline
    tables): the profiles files this run writes."""
    out = []
    for name, t in tables.items():
        out.append(f"[{name}]" if name else "")
        out += [f"{k} = {toml_value(v)}" for k, v in t.items()]
        out.append("")
    return "\n".join(out)


def seat_profile(genesis, rpc_names):
    """The image's profiles file: two deployments, `e2e` and `e2e-b`, each with the seat entry
    `attested`, both on this run's validator (one chain, two seats of one TD), on their own ports,
    their chain read through the TLS providers under the test CA."""
    rpc = [f"https://{h}:{p}" + ("/?api-key={rpc_key}" if len(rpc_names) == 1 else "") for h, p in rpc_names]
    tables = {"": {"default": "e2e"}}
    for name, port in [("e2e", SEAT_PORT), ("e2e-b", SEAT_PORT_B)]:
        tables.update({
            name: {"cluster": "local", "rpc": rpc, "genesis": genesis, "commitment": "finalized", "mint": REPORT["mint"], "builder": REPORT["builder"],
                   "programs": {"base": REPORT["program"]}},
            # Any fee: the consumer's requests offer the seat 0 (the stock floors would refuse them),
            # every term of the floor (`fees::Floors`) set to nothing, the AES-128-GCM suite's own terms too.
            f"{name}.seats.attested": {"min_fee": 0, "min_fee_checked": 0, "min_fee_per_kb": 0, "min_fee_per_request": 0,
                                       "min_fee_per_response_record": 0, "min_fee_per_response_kb": 0,
                                       "min_fee_checked_aes128": 0, "min_fee_per_response_record_aes128": 0,
                                       "min_fee_per_response_kb_aes128": 0},
            f"{name}.seats.attested.attested": {"rpc_roots": ["/etc/pqtlsn-sol/rpc-roots/test-ca.der"], "host_input": ["fw_cfg:opt/pqtlsn/host"],
                                                "journal_dir": "/var/lib/pqtlsn-seat", "quote_device": "test", "expiry_slots": 1_000_000},
            f"{name}.seats.attested.serve": {"listen": f"0.0.0.0:{port}", "engines": ["authenticated", "asymmetric"], "servers": [SERVER],
                                             "max_sessions": 2, "memory_budget_mb": POOL["memory_budget_mb"]},
            f"{name}.seats.attested.serve.deadlines_s": {"hello": 30, "phase": 120, "idle": 120},
            f"{name}.seats.attested.serve.limits": {"puzzle_bits": 8},
        })
    return toml(tables)


# The image's shared session pool: two sessions at once in the 4 GiB VM, every identity together.
POOL = {"max_sessions": 2, "memory_budget_mb": 2816}


def image_toml():
    """The image's description: both deployments, one identity each, and the pool they share."""
    out = [f"max_sessions = {POOL['max_sessions']}", f"memory_budget_mb = {POOL['memory_budget_mb']}", ""]
    for name in DEPLOYMENTS:
        out += ["[[deployment]]", f'profile = "{name}"', "identities = 1", ""]
    return "\n".join(out)


def profile_of(name):
    """Profile `name` as `local up` wrote it (tomllib, Python 3.11+)."""
    import tomllib
    with open(os.path.join(W, "home", "profiles.toml"), "rb") as f:
        return tomllib.load(f)[name]


def prover_profiles(tag, seats, rpc=None, profile="e2e"):
    """A profiles file for one prover run: profile `profile` as `local up` wrote it, with the prover
    key, the seats it proves through (`{name: (account, port)}`) and its `prover` section; `rpc` in
    place of the profile's endpoints (the colluding prover reads through the host's provider)."""
    p = profile_of(profile)
    top = {k: v for k, v in p.items() if not isinstance(v, dict) or k == "programs"}
    top.pop("local", None)
    top.pop("seats", None)
    top.pop("prover", None)
    top["keypair"] = kp("prover")
    top["token"] = "auto"
    if rpc:
        top["rpc"] = [rpc]
    tables = {"": {"default": profile}, profile: top}
    for name, (account, port) in seats.items():
        tables[f"{profile}.seats.{name}"] = {"account": account, "tcp": f"127.0.0.1:{port}"}
    tables[f"{profile}.prover"] = {"seats": list(seats), "poll_s": 1}
    f = os.path.join(W, f"prover-{tag}.toml")
    with open(f, "w") as o:
        o.write(toml(tables))
    return f


def build_image(genesis):
    cfg = os.path.join(W, "image", "profiles.toml")
    overlay = os.path.join(W, "image", "rootfs")
    shutil.rmtree(overlay, ignore_errors=True)
    os.makedirs(os.path.join(overlay, "etc", "pqtlsn-sol", "rpc-roots"))
    shutil.copy(os.path.join(W, "ca", "test-ca.der"), os.path.join(overlay, "etc", "pqtlsn-sol", "rpc-roots", "test-ca.der"))
    # QEMU's user network: the host is 10.0.2.2. Three names, three "providers".
    with open(os.path.join(overlay, "etc", "hosts"), "w") as f:
        f.write("127.0.0.1 localhost\n::1 localhost\n" + "".join(f"10.0.2.2 {h}\n" for h, _ in PROXIES))
    with open(cfg, "w") as f:
        f.write(seat_profile(genesis, PROXIES))
    image = os.path.join(W, "image", "image.toml")
    with open(image, "w") as f:
        f.write(image_toml())
    sh("build-image", [os.path.join(REPO, "seat", "image", "build.sh")], cwd=REPO,
       extra_env={"SEAT_VARIANT": "test", "SEAT_TEST_CONFIG": cfg, "SEAT_TEST_IMAGE": image, "SEAT_TEST_ROOTFS": overlay, "CARGO_TARGET_DIR": SOL_TARGET})
    out = os.path.join(REPO, "seat", "image", "target", "out-test")
    for f in ["seat.efi", "measure.json", "SHA256SUMS", "inputs.txt"]:
        shutil.copy(os.path.join(out, f), os.path.join(W, "image", f))
    REPORT["image_sha256"] = hashlib.sha256(open(os.path.join(W, "image", "seat.efi"), "rb").read()).hexdigest()


def td_registers(shape, issued, tag):
    out = os.path.join(W, "image", f"test-td-{tag}.json")
    r = json.loads(sh("td-registers", [sys.executable, os.path.join(HERE, "td_registers.py"), "--measure", os.path.join(W, "image", "measure.json"),
                                       "--ovmf", os.path.join(OVMF, "OVMF_CODE_4M.fd"), "--smp", str(shape["smp"]), "--mem", str(shape["mem"]),
                                       "--issued", str(issued), "--out", out]))
    return out, r


def proxies():
    for i, (host, port) in enumerate(PROXIES):
        ctl = os.path.join(W, f"proxy-{i}.json")
        set_proxy(i, {"mode": "honest"})
        bg(f"proxy-{i}", [sys.executable, os.path.join(HERE, "rpc_proxy.py"), "--listen", f"127.0.0.1:{port}",
                          "--cert", os.path.join(W, "ca", f"{host}.leaf.pem"), "--key", os.path.join(W, "ca", f"{host}.leaf.key"),
                          "--rogue-cert", os.path.join(W, "ca", f"{host}.rogue.pem"), "--rogue-key", os.path.join(W, "ca", f"{host}.rogue.key"),
                          "--upstream", REPORT["rpc"], "--control", ctl, "--log", os.path.join(W, "logs", f"proxy-{i}.jsonl"),
                          "--pid-file", os.path.join(W, "pids", f"proxy-{i}.self.pid")] + (["--api-key", RPC_KEY] if len(PROXIES) == 1 else []))


PROVER_PROXY = 18446 + PORT_OFFSET


def prover_proxy():
    """A plain loopback provider for the prover's own reads (index 3): the colluding prover reads
    the host's false chain through it."""
    set_proxy(3, {"mode": "honest"})
    bg("proxy-3", [sys.executable, os.path.join(HERE, "rpc_proxy.py"), "--plain", "--listen", f"127.0.0.1:{PROVER_PROXY}", "--cert", "-", "--key", "-",
                   "--upstream", REPORT["rpc"], "--control", os.path.join(W, "proxy-3.json"), "--log", os.path.join(W, "logs", "proxy-3.jsonl"),
                   "--pid-file", os.path.join(W, "pids", "proxy-3.self.pid")])


def all_proxies():
    """Every proxy's index: the seat's providers (0.., as many as the image names) and the prover's (3),
    whatever the number of providers."""
    return list(range(len(PROXIES))) + [3]


def set_proxy(i, ctl):
    p = os.path.join(W, f"proxy-{i}.json")
    with open(p + ".tmp", "w") as f:
        json.dump(ctl, f)
    os.replace(p + ".tmp", p)


def proxy_log(i, since=0.0):
    try:
        return [x for x in (json.loads(l) for l in open(os.path.join(W, "logs", f"proxy-{i}.jsonl"))) if x["t"] >= since]
    except OSError:
        return []


# --- The chain, as the harness reads it ----------------------------------------------------------


def rpc(method, params, url=None):
    import urllib.request
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url or REPORT["rpc"], data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read())


def chain_unix(url=None):
    """The validator's clock: the block time of its last confirmed slot."""
    return rpc("getBlockTime", [rpc("getSlot", [{"commitment": "confirmed"}], url)["result"]], url)["result"]


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    return n.to_bytes(32, "big")


def account(addr, url=None, commitment="confirmed"):
    v = rpc("getAccountInfo", [addr, {"encoding": "base64", "commitment": commitment}], url)["result"]["value"]
    return None if v is None else base64.b64decode(v["data"][0])


# The request account's magic, state offset and state names from the wire crate's generated layouts
# (explorer/layouts.json, `cargo run -q -p pqtlsn-sol-wire --example layouts -- --json`).
with open(os.path.join(REPO, "explorer", "layouts.json")) as _f:
    _L = json.load(_f)
REQUEST_MAGIC = _L["magic"]["request"].encode()
REQUEST_STATE_AT = next(f["at"] for f in _L["request_head"]["fields"] if f["name"] == "STATE")
STATES = {v: n for n, v in _L["states"].items()}


def request_field(addr, name, url=None):
    """Field `name` of the request account's head (little-endian, as layouts.json places it)."""
    f = next(f for f in _L["request_head"]["fields"] if f["name"] == name)
    return int.from_bytes(account(addr, url)[f["at"]:f["at"] + f["len"]], "little")


def request_state(addr, url=None):
    d = account(addr, url)
    if d is None:
        return None
    if d[:8] != REQUEST_MAGIC:
        raise RuntimeError(f"{addr}: not a {REQUEST_MAGIC.decode()} request account (magic {d[:8]!r})")
    return d[REQUEST_STATE_AT]


def pda(program, *seeds):
    args = [f"{AGAVE}/solana", "find-program-derived-address", program, *seeds, "--output", "json"]
    return json.loads(sh("pda", args))["address"]


def program_logs_of_signature(sig):
    r = rpc("getTransaction", [sig, {"encoding": "json", "commitment": "confirmed", "maxSupportedTransactionVersion": 1}])["result"]
    return None if r is None else r["meta"]["logMessages"]


def sigs_for(addr, url=None):
    return rpc("getSignaturesForAddress", [addr, {"commitment": "confirmed"}], url)["result"]


# --- The seat VM ---------------------------------------------------------------------------------


class Vm:
    def __init__(self, name, shape, test_td, host_input, rtc=None, port=HOST_PORT, esp_extra=None, cmdline=None, port_b=None):
        """`esp_extra`: files a hostile host adds to the ESP, {path under the ESP: bytes}. `cmdline`: a
        hostile host starts the UKI with this command line in place of its own, as a boot option's
        load options would: QEMU hands the firmware the UKI and the command line (`-kernel`,
        `-append`), and systemd-stub, without Secure Boot, takes the one it is passed."""
        self.name, self.dir = name, os.path.join(W, "vm", name)
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(os.path.join(self.dir, "esp", "EFI", "BOOT"))
        os.makedirs(os.path.join(self.dir, "tpm"))
        shutil.copy(os.path.join(W, "image", "seat.efi"), os.path.join(self.dir, "esp", "EFI", "BOOT", "BOOTX64.EFI"))
        for rel, data in (esp_extra or {}).items():
            p = os.path.join(self.dir, "esp", rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
        shutil.copy(os.path.join(OVMF, "OVMF_VARS_4M.fd"), os.path.join(self.dir, "vars.fd"))
        hi = os.path.join(self.dir, "host.json")
        with open(hi, "w") as f:
            json.dump(host_input, f)
        sock = os.path.join(self.dir, "swtpm.sock")
        sh("swtpm", ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={self.dir}/tpm", "--ctrl", f"type=unixio,path={sock}",
                     "--pid", f"file={W}/pids/swtpm-{name}.pid", "--log", f"file={self.dir}/swtpm.log", "--terminate", "--daemon"])
        wait_for(lambda: os.path.exists(sock), 10, "swtpm")
        self.serial = os.path.join(self.dir, "serial.log")
        args = ["qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host,-kvmclock", "-smp", str(shape["smp"]), "-m", str(shape["mem"]),
                "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={OVMF}/OVMF_CODE_4M.fd",
                "-drive", f"if=pflash,format=raw,unit=1,file={self.dir}/vars.fd",
                "-drive", f"if=none,id=esp,format=raw,readonly=on,file=fat:{self.dir}/esp", "-device", "virtio-blk-pci,drive=esp,bootindex=1",
                "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{port}-:{SEAT_PORT}" + (f",hostfwd=tcp:127.0.0.1:{port_b}-:{SEAT_PORT_B}" if port_b else ""),
                "-device", "virtio-net-pci,netdev=n0,romfile=",
                "-chardev", f"socket,id=chrtpm,path={sock}", "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-tis,tpmdev=tpm0",
                "-fw_cfg", f"name=opt/pqtlsn/test-td,file={test_td}", "-fw_cfg", f"name=opt/pqtlsn/host,file={hi}",
                "-display", "none", "-monitor", "none", "-serial", f"file:{self.serial}", "-no-reboot"]
        # No kvmclock (a TD has none to trust): the guest's wall clock is the RTC, which the host
        # sets (-rtc base=...), as a TD's host does.
        if rtc:
            args += ["-rtc", f"base={rtc}"]
        if cmdline is not None:
            args += ["-kernel", os.path.join(W, "image", "seat.efi"), "-append", cmdline]
        self.qemu = bg(f"qemu-{name}", args)
        self.port, self.port_b = port, port_b

    def events(self):
        """The seat's JSON log lines on the console. The kernel's console messages share the serial
        line and can land inside one (`...00[    1.646648] clocksource: ...\n00...`): cut them out."""
        out = []
        try:
            text = re.sub(r"\[ *\d+\.\d+\] [^\r\n]*\r?\n", "", open(self.serial, errors="replace").read())
            for line in text.splitlines():
                i = line.find('{"t":')
                if i >= 0:
                    try:
                        out.append(json.loads(line[i:].strip()))
                    except ValueError:
                        pass
        except OSError:
            pass
        return out

    def pcrs(self):
        """The vTPM's SHA-384 PCRs `/init` printed: what the firmware, systemd-stub and the kernel
        measured of this boot."""
        try:
            text = open(self.serial, errors="replace").read()
        except OSError:
            return {}
        return {int(p): h.lower() for p, h in re.findall(r"pqtlsn-seat: tpm pcr-sha384 (\d+) ([0-9A-Fa-f]{96})", text)}

    def event(self, ev, secs, pred=lambda e: True, identity="e2e/0"):
        """The first event `ev` of `identity` (each seat line names the identity it is of; the
        supervisor's own lines about an identity too) that `pred` takes; `identity=None`: of any."""
        def f():
            if self.qemu.poll() is not None:
                raise RuntimeError(f"vm {self.name} exited ({self.qemu.returncode}); serial tail:\n{self.tail()}")
            return next((e for e in self.events() if e.get("ev") == ev and (identity is None or e.get("identity") == identity) and pred(e)), None)
        return wait_for(f, secs, f"vm {self.name}: {ev} of {identity or 'any identity'}")

    def keys(self, secs, pred=lambda e: True, identity="e2e/0"):
        """The seat's keys line (`link_key_sha3`, `link_key_keccak`) with the `jorts_pk` of the
        `jorts_key` line the same process printed after it (the Jorts key is made beside the
        host's input and the chain's first reads)."""
        k = self.event("keys", secs, pred, identity)
        j = self.event("jorts_key", secs, lambda e: e.get("generation") == k.get("generation") and e["t"] >= k["t"], identity)
        return {**k, "jorts_pk": j["jorts_pk"], "jorts_height": j.get("height")}

    def tail(self, n=40):
        try:
            return "".join(open(self.serial, errors="replace").readlines()[-n:])
        except OSError:
            return ""

    def stop(self):
        stop(f"qemu-{self.name}")
        try:
            self.qemu.wait(timeout=10)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"vm {self.name}: QEMU (PID {self.qemu.pid}) did not exit 10 s after SIGTERM")
        stop(f"swtpm-{self.name}")


def keypair_bytes(name):
    return json.load(open(os.path.join(W, "keys", f"{name}.json")))


# --- Collateral ----------------------------------------------------------------------------------


def post_collateral(tag, issued, status="UpToDate", revoke=False):
    B = bins()
    f = os.path.join(W, "collateral", f"{tag}.json")
    os.makedirs(os.path.dirname(f), exist_ok=True)
    args = [B["collateral"], "--issued", str(issued), "--status", status] + (["--revoke-pck"] if revoke else [])
    with open(f, "w") as o:
        o.write(sh(f"collateral-{tag}", args))
    out = sol(f"post-collateral-{tag}", "seat", "attest", "collateral", "post", "--collateral", f, "--root", "test")
    log(f"collateral {tag}: issued {issued} status {status} revoke_pck {revoke}: {out.strip().splitlines()[-1] if out.strip() else 'posted'}")


# --- The prover and the consumer -----------------------------------------------------------------


def sol(name, *args, profile="e2e", keypair=None, check=True, profiles=None):
    """`pqtlsn-sol` under this run's profiles (`profile`), signing with `keypair` (a key of keys/)
    or the profile's (the payer's)."""
    k = ["--keypair", kp(keypair)] if keypair else []
    return sh(name, [bins()["sol"], "--profiles", profiles or os.path.join(W, "home", "profiles.toml"), "--profile", profile, "-y", *k, *args], check=check)


def measured(x):
    """The `{image, platform}` pair of a seat's `quote` line, a record (`check_attestation`) or
    `td_registers.py`'s output: what a consumer's lists name (measurement version 3)."""
    return {"image": x["image"], "platform": x["platform"]}


def policy_args(measurements):
    """`--image` and `--platform` for a consumer's attested policy accepting these `{image,
    platform}` pairs: every image listed, every platform listed (the consumer takes a listed image
    on any listed platform)."""
    images = list(dict.fromkeys(m["image"] for m in measurements))
    platforms = list(dict.fromkeys(m["platform"] for m in measurements))
    return [x for i in images for x in ("--image", i)] + [x for p in platforms for x in ("--platform", p)]


def consumer_init(measurements, tag, profile="e2e"):
    """Init with no seat (any seat may be asked), then the attested policy: the test root and these
    `{image, platform}` pairs."""
    sol(f"consumer-init-{tag}", "consumer", "init", URL, "--pointer", POINTER, "--type", "number", "--any-seat", "--spki", REPORT["spki"],
        "--seat-fee", "0", "--max-age-s", "3600", profile=profile)
    sol(f"consumer-init-attested-{tag}", "consumer", "init-attested", "--root", "test", *policy_args(measurements), profile=profile)


def kp(name):
    return os.path.join(W, "keys", f"{name}.json")


def consumer_ask(tag, seat, nonce, profile="e2e"):
    out = sol(f"ask-{tag}", "consumer", "ask", "--nonce", str(nonce), "--seat", seat, profile=profile)
    return re.search(r"^request (\S+)", out, re.M).group(1)


# The longest a seat holds an endorsed session's release through reads that fail
# (pqtlsn_sol_seat::chain::hold_wait: the longest commit window and the release window, each with
# its finalized lag, at the slowest slot), from layouts.json's limits.
_LIM = _L["limits"]
HOLD_WAIT_S = (_LIM["request::MAX_COMMIT_WINDOW_SLOTS"] + _LIM["request::RELEASE_WINDOW_SLOTS"] + 2 * _LIM["timing::FINALITY_SLOTS"]) \
    * _LIM["timing::SLOWEST_SLOT_MS"] // 1000


def session(tag, seat, port, nonce, during=None, after_response=None, vm=None, timeout=600, req=None, rpc=None):
    """The consumer asks naming `seat` (or `req`, a request it asked before); the prover (reading
    and sending through `rpc` when given, else the profile's endpoints) (`prover run`, one round, this request only:
    another case's request left open, its seat gone or refusing, is never this case's) runs the
    session with the seat at `port`, commits with the seat's endorsement, opens and settles.
    `after_response` runs once `vm`'s console shows the session's response phase ended (the moment
    between the session and the commitment). Returns (request, prover exit, request state, the
    receipt's path)."""
    req = req or consumer_ask(tag, seat, nonce)
    profiles = prover_profiles(tag, {tag: (seat, port)}, rpc=rpc)
    t0 = time.time()
    p = bg(f"prover-{tag}", [bins()["sol"], "--profiles", profiles, "--profile", "e2e", "-y", "prover", "run", "--rounds", "1", "--request", req])
    if during:
        during(req)
    if after_response:
        wait_for(lambda: p.poll() is not None or any(e.get("ev") == "phase" and e.get("phase") == "response" and e["t"] / 1000 >= t0 for e in vm.events()),
                 600, f"{tag}: the session's response phase")
        after_response()
    try:
        rc = p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        stop(f"prover-{tag}")
        rc = "timeout"
    os.unlink(os.path.join(W, "pids", f"prover-{tag}.pid")) if os.path.exists(os.path.join(W, "pids", f"prover-{tag}.pid")) else None
    st = request_state(req)
    log(f"session {tag}: request {req} prover exit {rc} after {time.time() - t0:.0f} s, request {STATES.get(st, st)}")
    return req, rc, st, receipt_path(req)


def receipt_path(req, profile="e2e"):
    """Where `pqtlsn-sol` keeps the receipt of request `req`'s session (`answer::receipt_path`:
    `<PQTLSN_SOL_HOME>/<profile>/receipts/<request>.pqtlsn`), whether or not it wrote one."""
    return os.path.join(W, "home", profile, "receipts", f"{req}.pqtlsn")


def check_attestation(seat, vm_keys):
    att = pda(REPORT["program"], "string:attest", f"pubkey:{seat}")
    # The release key is the record's `pk`; the seat's console names it `jorts_pk`.
    d = account(att)
    if d is None:
        return None
    # pqtlsn_sol_wire::attest::attestation (PQSLATT4, 528 bytes): the record's fields, then its
    # appraisal block (attest::appraisal, 248 bytes) at APPRAISAL 280.
    if len(d) != 528 or d[:8] != b"PQSLATT4":
        raise RuntimeError(f"{att}: not an attestation record ({len(d)} bytes, magic {d[:8]!r})")
    i64 = lambda o: int.from_bytes(d[o:o + 8], "little", signed=True)  # noqa: E731
    ap = 280
    return {"attestation": att, "magic": d[:8].decode(), "pk": d[40:80].hex(), "payer": d[80:112].hex(), "link_key_hash": d[112:144].hex(),
            "slot": i64(144), "valid_until": i64(152), "quote_slot": i64(160), "collateral_issued": i64(168), "quote_digest": d[176:208].hex(),
            "tee": d[ap], "status": d[ap + 3], "measurement_version": d[ap + 4], "tcb_date": i64(ap + 8), "unix": i64(ap + 16),
            "image": d[ap + 40:ap + 72].hex(), "platform": d[ap + 72:ap + 104].hex(), "root": d[ap + 104:ap + 136].hex(),
            "pk_is_seats": d[40:80].hex() == vm_keys["jorts_pk"], "link_key_is_seats": d[112:144].hex() == vm_keys["link_key_keccak"]}


# --- The cases -----------------------------------------------------------------------------------


def boot_seat(name, shape=SHAPE, issued=None, rtc=None, port=HOST_PORT, test_td=None, td_attributes=None, host=None, **vm_args):
    """`td_attributes` (hex, 8 bytes): the attributes the host launches the TD with (the test platform
    reports them in its quotes). `host`: the host's input in place of the usual one."""
    issued = issued or REPORT["quote_issued"]
    td, regs = test_td or td_registers(shape, issued, f"{shape['smp']}x{shape['mem']}")
    if td_attributes:
        with open(td) as f:
            j = json.load(f)
        j["td_attributes"] = td_attributes
        td = os.path.join(W, f"test-td-{name}.json")
        with open(td, "w") as f:
            json.dump(j, f)
    # The host's input has an entry per deployment it runs: by default `e2e` alone.
    host = host or {"e2e": host_entry(f"127.0.0.1:{port}")}
    if len(PROXIES) == 1:
        for entry in host.values():
            entry.setdefault("rpc_key", RPC_KEY)
    vm = Vm(name, shape, td, host, rtc=rtc, port=port, **vm_args)
    return vm, regs


def host_entry(endpoint, owner=None):
    """One deployment's entry of the host's input: the owner (its keypair, or `owner`, an address),
    the seat's fee payer, the endpoint hint."""
    return {"owner": owner or keypair_bytes("owner"), "payer": keypair_bytes("seatpayer"), "endpoint": endpoint}


def case(name, f):
    log(f"=== case {name}")
    t = time.time()
    try:
        r = f()
        r["ok"] = r.get("ok", True)
    except Exception as e:  # recorded, and the run goes on to the next case
        r = {"ok": False, "error": str(e)[-3000:]}
    r["s"] = round(time.time() - t)
    REPORT["cases"][name] = r
    log(f"=== case {name}: {'PASS' if r['ok'] else 'FAIL'} {json.dumps({k: v for k, v in r.items() if k not in ('ok',)})[:3000]}")
    with open(os.path.join(W, "report.json"), "w") as f2:
        json.dump(REPORT, f2, indent=1)


def main():
    global W
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--cases", default="all")
    ap.add_argument("--skip-build", action="store_true")
    ap.add_argument("--providers", type=int, default=len(PROXIES), help="how many RPC providers the image names (1: the key comes from the host)")
    a = ap.parse_args()
    del PROXIES[max(1, a.providers):]
    REPORT["providers"] = len(PROXIES)
    W = os.path.abspath(a.dir)
    for d in ["logs", "pids", "image", "vm"]:
        os.makedirs(os.path.join(W, d), exist_ok=True)
    open(os.path.join(W, "transcript.log"), "w").close()
    # launch.sh's PID file stops the run: SIGTERM ends it through the cases' `finally`, which stops
    # every VM, proxy and validator it started, each by its own PID file.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    import cases  # noqa: E402  (beside this file)
    cases.run(sys.modules[__name__], a)


if __name__ == "__main__":
    sys.path.insert(0, HERE)
    main()
