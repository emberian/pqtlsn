#!/usr/bin/env python3
"""Read-only checks of Solana mainnet for deploying sol-pqtlsn (sol/DEPLOY.md, "Mainnet").

    python3 sol/mainnet.py preflight [--so FILE] [--program ID] [--payer ADDR]
    python3 sol/mainnet.py verify --program ID --so FILE
    python3 sol/mainnet.py so FILE
    python3 sol/mainnet.py mints RUNNING NEW
    python3 sol/mainnet.py requests --program ID

`preflight`: the cluster is mainnet; the DREGG mint exists with the shape the program handles
(Token-2022, 6 decimals, no mint or freeze authority, no extension but the metadata pointer and the
metadata); the builders' associated token account (exists, or who creates it); the feature gates the
program needs; the upgrade authority's balance; the rent of every account at today's rate; recent
priority fees. With `--so`, also `so`'s checks; with `--program`, the deployed program's state; with
both, `mints`' check of the deployed program against `--so`.

`verify`: the bytes the cluster runs for `--program` are `--so`'s (the ProgramData account's ELF
equals the file, and whatever follows it up to the account's end is zero).

`requests`: the program's request accounts by layout, state and whether settled, and the latest
deadline among the unsettled: what an upgrade waits for (sol/DEPLOY.md, "Upgrading in place").

`so`: a built `.so` holds the mainnet mint, the builders' wallet and Intel's root key hash, and not
the devnet test mint or the test root.

`mints`: an upgrade from the program in RUNNING (`solana program dump`) to NEW keeps the DREGG mint:
each pins exactly one of the mints this script knows, the same one. The mint is the build's, not
stored per request: `Settle` and `CloseRequest` take only the running build's, so an upgrade to a
build with another mint freezes every funded escrow until one with the old mint runs again
(sol/DEPLOY.md, "Upgrading in place").

The RPC endpoint is Helius, with the key read from ~/.helius-key at run time (never printed, never
in a command line), unless --rpc names another (https://api.mainnet-beta.solana.com works for all
but the largest reads). Only the read methods in READ_ONLY are ever sent: this script cannot send a
transaction.
"""

import base64
import hashlib
import json
import os
import statistics
import sys
import urllib.request

MAINNET_GENESIS = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"
DREGG_MINT = "XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump"
BUILDERS = "J2pW9PQdkJTy2PTzdFUnYFHgbT8btCaY7ZqYHpMFJF5G"
UPGRADE_AUTHORITY = "9WzXc4RnZuaNdSGyDzKsF71ALyFmCTAT1h5mMJCW9zsB"
DEVNET_TEST_MINT = "BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB"
TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
LOADER = "BPFLoaderUpgradeab1e11111111111111111111111"
FEATURE_OWNER = "Feature111111111111111111111111111111111111"
# Intel's SGX Root CA key, and the test PKI's root key (pqtlsn_attest): x || y.
INTEL_ROOT_KEY = "0ba9c4c0c0c86193a3fe23d6b02cda10a8bbd4e88e48b4458561a36e705525f5"
TEST_ROOT_KEY = "0217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed"
# agave-feature-set 4.3.2.
FEATURES_NEEDED = {
    "5cC3foj77CWun58pC51ebHFUWavHWKarWyR5UUik7dnC": "SBPFv3 deployment and execution (SIMD-0178/0189/0377): the program is built --arch v3",
    "srremy31J5Y25FrAApwVb9kZcfXbusYMMsvTK9aWv5q": "secp256r1 precompile (SIMD-0075): attested seats' P-256 signatures",
}
FEATURES_OPTIONAL = {
    "txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL": "v1 transactions (SIMD-0385): `open`/`release` in 4,096-byte transactions; legacy ones otherwise",
}
# Token-2022 extension types (spl-token-2022-interface 4.0.0, ExtensionType).
EXTENSIONS = [
    "Uninitialized", "TransferFeeConfig", "TransferFeeAmount", "MintCloseAuthority", "ConfidentialTransferMint",
    "ConfidentialTransferAccount", "DefaultAccountState", "ImmutableOwner", "MemoTransfer", "NonTransferable",
    "InterestBearingConfig", "CpiGuard", "PermanentDelegate", "NonTransferableAccount", "TransferHook",
    "TransferHookAccount", "ConfidentialTransferFeeConfig", "ConfidentialTransferFeeAmount", "MetadataPointer",
    "TokenMetadata", "GroupPointer", "TokenGroup", "GroupMemberPointer", "TokenGroupMember", "ConfidentialMintBurn",
    "ScaledUiAmount", "Pausable", "PausableAccount", "PermissionedBurn",
]
MINT_EXTENSIONS_OK = {18, 19}  # MetadataPointer, TokenMetadata
ACCOUNT_EXTENSIONS_OK = {7}  # ImmutableOwner
# Account sizes in bytes (pqtlsn_sol_wire, sol/program/src/lib.rs `tail::len`; checked 2026-12-10).
ACCOUNTS = [
    ("program account (loader)", 36, "once; held for good"),
    ("seat", 369, "per seat; back to its owner at CloseSeat less a 40-byte tombstone"),
    ("seat tombstone (kept at CloseSeat)", 40, "per closed seat; never refunded"),
    ("seat attestation record", 512, "per attested seat (PQSLATT3)"),
    ("PCK CA record", 110, "once per PCK CA (Platform or Processor)"),
    ("CRL record", 3842, "once per issuer (Intel's root CA, the PCK CA)"),
    ("TCB info record", 110 + 3285, "once per FMSPC"),
    ("QE identity record", 110 + 320, "once"),
    ("collateral buffer (largest)", 10240, "while a document is posted; closed after"),
    ("request, 1 query, no template bytes", 2160, "per request; back to its payer at CloseRequest"),
    ("request, 8 queries, 4,096 template bytes", 8064 + 4096, "the largest request"),
    ("request escrow (Token-2022 account)", 165, "per request; back at CloseRequest"),
    ("response buffer for a 16.5 kB response", 32 + 16865, "per request; back to the prover at CloseBuffer"),
    ("builders' associated token account", 170, "once, if missing (request create creates it)"),
]
READ_ONLY = {
    "getGenesisHash", "getAccountInfo", "getMultipleAccounts", "getMinimumBalanceForRentExemption",
    "getBalance", "getRecentPrioritizationFees", "getPriorityFeeEstimate", "getProgramAccounts", "getSlot",
}
# pqtlsn_sol_wire::account::request: the layout's magic, states and the offsets read here, from the
# wire crate's generated layouts (explorer/layouts.json, `cargo run -q -p pqtlsn-sol-wire --example
# layouts -- --json`).
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "explorer", "layouts.json")) as _f:
    _L = json.load(_f)
_AT = {f["name"]: f["at"] for f in _L["request_head"]["fields"]}
REQUEST_MAGICS = [_L["magic"]["request"].encode()]
REQUEST_STATES = [n for n, _ in sorted(_L["states"].items(), key=lambda kv: kv[1])]
STATE, SETTLED, DEADLINE_SLOT = _AT["STATE"], _AT["SETTLED"], _AT["DEADLINE_SLOT"]
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * (len(s) - len(s.lstrip("1"))) + raw


def b58encode(b):
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + out


P = 2**255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P


def on_curve(b):
    """Whether 32 bytes decompress to an Ed25519 point (a PDA must not)."""
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    if y >= P:
        return False
    u = (y * y - 1) % P
    v = (D * y * y + 1) % P
    x2 = u * pow(v, P - 2, P) % P
    if x2 == 0:
        return True
    x = pow(x2, (P + 3) // 8, P)
    return x * x % P == x2 or x * x % P == (P - x2) % P


def pda(seeds, program):
    for bump in range(255, -1, -1):
        h = hashlib.sha256(b"".join(seeds) + bytes([bump]) + b58decode(program) + b"ProgramDerivedAddress").digest()
        if not on_curve(h):
            return b58encode(h)
    raise ValueError("no PDA")


def ata(owner, mint):
    return pda([b58decode(owner), b58decode(TOKEN_2022), b58decode(mint)], ATA_PROGRAM)


class Rpc:
    def __init__(self, url):
        self._url = url

    def __call__(self, method, params):
        if method not in READ_ONLY:
            raise SystemExit(f"refused: {method} is not a read")
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        req = urllib.request.Request(self._url, body, {"Content-Type": "application/json", "User-Agent": "pqtlsn-preflight"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                resp = json.load(r)
        except Exception as e:  # the URL may hold a key: never echo it
            raise SystemExit(f"{method}: {type(e).__name__}: {str(e).replace(self._url, '<rpc>')}") from None
        if "error" in resp:
            raise SystemExit(f"{method}: {resp['error']}")
        return resp["result"]

    def account(self, addr):
        v = self("getAccountInfo", [addr, {"encoding": "base64", "commitment": "finalized"}])["value"]
        if v is None:
            return None
        return {"owner": v["owner"], "lamports": v["lamports"], "data": base64.b64decode(v["data"][0]), "executable": v["executable"]}

    def rent(self, n):
        return self("getMinimumBalanceForRentExemption", [n])


def rpc_from(args):
    if "--rpc" in args:
        return Rpc(args[args.index("--rpc") + 1])
    with open(os.path.expanduser("~/.helius-key")) as f:
        key = f.read().strip()
    return Rpc(f"https://mainnet.helius-rpc.com/?api-key={key}")


def opt(args, k):
    return args[args.index(k) + 1] if k in args else None


def sol(lamports):
    return f"{lamports / 1e9:.9f} SOL"


class Report:
    def __init__(self):
        self.failed = []

    def ok(self, what):
        print(f"  ok    {what}")

    def bad(self, what):
        print(f"  FAIL  {what}")
        self.failed.append(what)

    def note(self, what):
        print(f"  note  {what}")

    def check(self, cond, what):
        (self.ok if cond else self.bad)(what)


def tlv(d, start):
    out = []
    i = start
    while i + 4 <= len(d):
        t, n = int.from_bytes(d[i:i + 2], "little"), int.from_bytes(d[i + 2:i + 4], "little")
        if t == 0:
            break
        out.append(t)
        i += 4 + n
    return out


def ext_names(ts):
    return ", ".join(EXTENSIONS[t] if t < len(EXTENSIONS) else str(t) for t in ts) or "none"


def check_so(path, r):
    d = open(path, "rb").read()
    print(f"{path}: {len(d):,} B, SHA-256 {hashlib.sha256(d).hexdigest()}")
    r.check(b58decode(DREGG_MINT) in d, "holds the mainnet DREGG mint")
    r.check(b58decode(BUILDERS) in d, "holds the builders' wallet")
    r.check(b58decode(DEVNET_TEST_MINT) not in d, "does not hold the devnet test mint")
    r.check(bytes.fromhex(INTEL_ROOT_KEY) in d, "holds Intel's SGX root key")
    r.check(bytes.fromhex(TEST_ROOT_KEY) not in d, "does not hold the test PKI's root key")
    return len(d)


def pinned_mints(elf):
    """The mints this script knows that `elf` holds (a build pins one)."""
    return sorted(m for m in (DREGG_MINT, DEVNET_TEST_MINT) if b58decode(m) in elf)


def check_mints(running, new, r):
    a, b = pinned_mints(running), pinned_mints(new)
    r.check(len(a) == 1 and a == b,
            f"the new build pins the running one's mint (running {a or 'none known'}, new {b or 'none known'}): "
            "Settle and CloseRequest take only the running build's mint, so another freezes every funded escrow")


def mints(args):
    r = Report()
    check_mints(open(args[0], "rb").read(), open(args[1], "rb").read(), r)
    return 1 if r.failed else 0


def preflight(args):
    rpc, r = rpc_from(args), Report()
    so_len = None
    if opt(args, "--so"):
        print("the build")
        so_len = check_so(opt(args, "--so"), r)
    print("the cluster")
    g = rpc("getGenesisHash", [])
    r.check(g == MAINNET_GENESIS, f"genesis hash {g} is mainnet-beta's")

    print(f"the DREGG mint {DREGG_MINT}")
    m = rpc.account(DREGG_MINT)
    if m is None:
        r.bad("the mint does not exist")
    else:
        d = m["data"]
        r.check(m["owner"] == TOKEN_2022, f"owned by Token-2022 ({m['owner']})")
        r.check(int.from_bytes(d[0:4], "little") == 0, "no mint authority (supply is fixed)")
        r.check(int.from_bytes(d[46:50], "little") == 0, "no freeze authority (no account can be frozen)")
        r.check(d[44] == 6, f"{d[44]} decimals (6 expected)")
        r.check(d[45] == 1, "initialized")
        r.note(f"supply {int.from_bytes(d[36:44], 'little') / 1e6:,.6f} DREGG")
        exts = tlv(d, 166) if len(d) > 165 else []
        r.check(len(d) <= 82 or d[165] == 1, "account type: mint")
        r.check(set(exts) <= MINT_EXTENSIONS_OK, f"extensions: {ext_names(exts)} (only MetadataPointer and TokenMetadata are handled)")

    print(f"the builders' account (wallet {BUILDERS})")
    b_ata = ata(BUILDERS, DREGG_MINT)
    a = rpc.account(b_ata)
    if a is None:
        r.note(f"{b_ata} does not exist yet: the first `pqtlsn-sol request create` creates it (its payer pays "
               f"{sol(rpc.rent(170))} once), or the builders create it first: "
               f"spl-token create-account --owner {BUILDERS} {DREGG_MINT} --program-2022 --fee-payer <KEYPAIR>")
    else:
        d = a["data"]
        r.check(a["owner"] == TOKEN_2022, f"{b_ata} owned by Token-2022")
        r.check(b58encode(d[0:32]) == DREGG_MINT and b58encode(d[32:64]) == BUILDERS, "its mint and owner")
        r.check(d[108] == 1, "initialized, not frozen")
        exts = tlv(d, 166) if len(d) > 165 else []
        r.check(set(exts) <= ACCOUNT_EXTENSIONS_OK, f"extensions: {ext_names(exts)} (a required memo or other extension makes settlement return the builders' share to the requester)")

    print("feature gates")
    ids = list(FEATURES_NEEDED) + list(FEATURES_OPTIONAL)
    vals = rpc("getMultipleAccounts", [ids, {"encoding": "base64", "commitment": "finalized"}])["value"]
    for fid, v in zip(ids, vals):
        active = v is not None and v["owner"] == FEATURE_OWNER and base64.b64decode(v["data"][0])[:1] == b"\x01"
        what = FEATURES_NEEDED.get(fid) or FEATURES_OPTIONAL[fid]
        if fid in FEATURES_NEEDED:
            r.check(active, f"{fid}: {what}")
        else:
            r.note(f"{fid}: {'active' if active else 'inactive'}: {what}")

    print(f"the upgrade authority {UPGRADE_AUTHORITY}")
    bal = rpc("getBalance", [UPGRADE_AUTHORITY, {"commitment": "finalized"}])["value"]
    r.note(f"balance {sol(bal)} (it signs deploys and upgrades; the fee payer, --payer, pays the rent and fees)")
    payer = opt(args, "--payer")
    if payer:
        r.note(f"fee payer {payer}: balance {sol(rpc('getBalance', [payer, {'commitment': 'finalized'}])['value'])}")

    if opt(args, "--program"):
        print(f"the program {opt(args, '--program')}")
        d = program_state(rpc, opt(args, "--program"), r)
        if d is not None and opt(args, "--so"):
            check_mints(d[45:], open(opt(args, "--so"), "rb").read(), r)

    print("rent at today's rate (getMinimumBalanceForRentExemption)")
    per = rpc.rent(1) - rpc.rent(0)
    print(f"  {per:,} lamports a byte, {rpc.rent(0):,} for an empty account")
    rows = list(ACCOUNTS)
    if so_len:
        rows = [("ProgramData (header 45 + the .so)", 45 + so_len, "held while deployed; back on `solana program close`"),
                ("deploy buffer (header 37 + the .so)", 37 + so_len, "during deploy/upgrade only; back when it lands")] + rows
    for name, n, when in rows:
        print(f"  {sol(rpc.rent(n)):>18}  {n:>7,} B  {name}: {when}")
    if so_len:
        fund = rpc.rent(45 + so_len) + rpc.rent(37 + so_len) + rpc.rent(36)
        print(f"  to deploy, the fee payer holds at least {sol(fund)} (program, ProgramData, and the buffer it gets back), plus fees")

    print("priority fees (micro-lamports per compute unit)")
    if "--rpc" not in args:
        est = rpc("getPriorityFeeEstimate", [{"accountKeys": [LOADER, TOKEN_2022], "options": {"includeAllPriorityFeeLevels": True}}])
        lv = est["priorityFeeLevels"]
        print("  Helius getPriorityFeeEstimate (loader, Token-2022): " + ", ".join(f"{k} {lv[k]:,.0f}" for k in ("low", "medium", "high", "veryHigh")))
    fees = sorted(x["prioritizationFee"] for x in rpc("getRecentPrioritizationFees", [[TOKEN_2022]]))
    if fees:
        q = statistics.quantiles(fees, n=4) if len(fees) > 1 else [fees[0]] * 3
        print(f"  getRecentPrioritizationFees (Token-2022, last 150 slots): median {statistics.median(fees):,.0f}, p75 {q[2]:,.0f}, max {fees[-1]:,}")

    print()
    if r.failed:
        print(f"NOT READY: {len(r.failed)} check(s) failed")
        return 1
    print("all checks passed")
    return 0


def program_state(rpc, program, r):
    p = rpc.account(program)
    if p is None:
        r.note("not deployed")
        return None
    r.check(p["owner"] == LOADER and p["executable"], "an upgradeable-loader program")
    pd_addr = b58encode(p["data"][4:36])
    pd = rpc.account(pd_addr)
    d = pd["data"]
    auth = b58encode(d[13:45]) if d[12] == 1 else None
    r.check(auth == UPGRADE_AUTHORITY, f"upgrade authority {auth or 'none (final)'}")
    r.note(f"ProgramData {pd_addr}: {len(d) - 45:,} B of program, last deployed at slot {int.from_bytes(d[4:12], 'little')}")
    return d


def verify(args):
    rpc, r = rpc_from(args), Report()
    program, path = opt(args, "--program"), opt(args, "--so")
    f = open(path, "rb").read()
    d = program_state(rpc, program, r)
    if d is None:
        return 1
    elf = d[45:]
    same = elf[: len(f)] == f and not any(elf[len(f):])
    r.check(same, f"the cluster runs {path} (SHA-256 {hashlib.sha256(f).hexdigest()}; {len(f):,} B of {len(elf):,}, the rest zero)")
    return 0 if same else 1


def requests(args):
    rpc, program = rpc_from(args), opt(args, "--program")
    slot = rpc("getSlot", [{"commitment": "finalized"}])
    print(f"requests of {program} at slot {slot:,}")
    latest = 0
    for magic in REQUEST_MAGICS:
        accts = rpc("getProgramAccounts", [program, {"encoding": "base64", "commitment": "finalized",
                    "filters": [{"memcmp": {"offset": 0, "bytes": b58encode(magic)}}], "dataSlice": {"offset": 0, "length": DEADLINE_SLOT + 8}}])
        counts = {}
        for a in accts:
            d = base64.b64decode(a["account"]["data"][0])
            st = REQUEST_STATES[d[STATE]] if d[STATE] < len(REQUEST_STATES) else str(d[STATE])
            key = (st, "settled" if d[SETTLED] else "unsettled")
            counts[key] = counts.get(key, 0) + 1
            if not d[SETTLED]:
                latest = max(latest, int.from_bytes(d[DEADLINE_SLOT:DEADLINE_SLOT + 8], "little"))
        print(f"  {magic.decode()}: {len(accts)}" + "".join(f"\n    {n:>5}  {st} {s}" for (st, s), n in sorted(counts.items())))
    if latest:
        print(f"  the latest deadline among unsettled requests: slot {latest:,} ({(latest - slot) * 0.4 / 3600:+.1f} h at 400 ms a slot)")
    return 0


def main(argv):
    if len(argv) < 2 or argv[1] not in ("preflight", "verify", "so", "mints", "requests"):
        print(__doc__)
        return 2
    if argv[1] == "so":
        r = Report()
        check_so(argv[2], r)
        return 1 if r.failed else 0
    return {"preflight": preflight, "verify": verify, "mints": mints, "requests": requests}[argv[1]](argv[2:])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
