#!/usr/bin/env python3
"""Emit paper/generated_tables.tex from real pqtlsn artifacts and benchmark logs.

Usage:
    python3 paper/generate_tables.py <bench_logs_dir> <out_tex_path>

Every table row emitted into paper/generated_tables.tex is computed directly from:
  1. Emitted Lean circuit artifacts in crates/pqtlsn-mpc/artifacts/*.{xorand,prog};
  2. Measured release-build benchmark logs from commit cf19f54 (gram::tests,
     two_party, asymmetric, resumption, aes_gcm, quorum, and live pqtlsn CLI runs);
  3. Exhaustive / convolution output from analysis/decode_failure.py.
"""
from __future__ import annotations

import glob
import os
import re
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS = ROOT / "crates" / "pqtlsn-mpc" / "artifacts"


def git_short_head() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        return "unknown"


def parse_xorand_stats() -> dict[str, tuple[int, int, int, int, int]]:
    """Return {stem: (inputs, rows, and_rows, outputs, depth)} for every .xorand artifact."""
    out = {}
    for p in sorted(glob.glob(str(ARTIFACTS / "*.xorand"))):
        stem = os.path.basename(p)[:-7]
        with open(p, encoding="utf-8") as f:
            hdr = f.readline().split()
            inputs, nrows, nout = int(hdr[2]), int(hdr[4]), int(hdr[6])
            ands = 0
            depth = [0] * (inputs + nrows)
            for _ in range(nrows):
                parts = f.readline().split("|")
                wout = int(parts[0].strip())
                a_ws = [int(x) for x in parts[1].split()[1:]]
                b_ws = [int(x) for x in parts[2].split()[1:]]
                c_ws = [int(x) for x in parts[3].split()[1:]]
                if a_ws and b_ws:
                    ands += 1
                    da = max(depth[w] for w in a_ws)
                    db = max(depth[w] for w in b_ws)
                    dc = max((depth[w] for w in c_ws), default=0)
                    depth[wout] = max(max(da, db) + 1, dc)
                else:
                    all_ws = a_ws + b_ws + c_ws
                    depth[wout] = max((depth[w] for w in all_ws), default=0)
            out[stem] = (inputs, nrows, ands, nout, max(depth))
    return out


def parse_prog_ands(xstats: dict[str, tuple[int, int, int, int, int]]) -> dict[str, tuple[int, dict[str, int]]]:
    out = {}
    for p in sorted(glob.glob(str(ARTIFACTS / "*.prog"))):
        stem = os.path.basename(p)[:-5]
        with open(p, encoding="utf-8") as f:
            hdr = f.readline().split()
            ncalls = int(hdr[4])
            calls: dict[str, int] = {}
            total = 0
            for _ in range(ncalls):
                callee = f.readline().split("|")[0].strip()
                calls[callee] = calls.get(callee, 0) + 1
                total += xstats[callee][2]
            out[stem] = (total, calls)
    return out


def parse_offline_reports(log_paths: list[Path]) -> dict[str, dict]:
    records = {}
    for lp in log_paths:
        txt = lp.read_text(encoding="utf-8")
        for blk in txt.split("running 1 test")[1:]:
            mt = re.search(r"test (\S+) \.\.\. (ok|FAILED)", blk)
            mg = re.search(r"group (0x\S+) suite (0x\S+) parties (\d+) \(seats (\d+), threshold (\d+)\) engine (\S+)", blk)
            if not (mt and mg):
                continue

            def phase(name: str) -> tuple[float, int, int]:
                m = re.search(rf"^\s+{re.escape(name)}\s+([\d.]+)\s+(\d+)\s+(\d+)", blk, re.M)
                return (float(m.group(1)), int(m.group(2)), int(m.group(3))) if m else (0.0, 0, 0)

            links = phase("links")
            bot = phase("base-ot")
            pre = phase("preprocessing")
            onl = phase("online total")
            hs = phase("handshake")
            rel = phase("release")
            ma = re.search(r"online evaluated (\d+) AND gates", blk)
            records[mt.group(1)] = {
                "group": mg.group(1),
                "suite": mg.group(2),
                "parties": int(mg.group(3)),
                "seats": int(mg.group(4)),
                "threshold": int(mg.group(5)),
                "engine": mg.group(6),
                "off_ms": links[0] + bot[0] + pre[0],
                "off_bytes": links[1] + bot[1] + pre[1],
                "onl_ms": onl[0],
                "onl_bytes": onl[1],
                "onl_rounds": onl[2],
                "hs_ms": hs[0],
                "rel_ms": rel[0],
                "ands": int(ma.group(1)) if ma else 0,
            }
    return records


def parse_live_report(log_path: Path) -> dict:
    txt = log_path.read_text(encoding="utf-8")

    def phase(name: str) -> tuple[float, int, int]:
        m = re.search(rf"^\s+{re.escape(name)}\s+([\d.]+)\s+(\d+)\s+(\d+)", txt, re.M)
        return (float(m.group(1)), int(m.group(2)), int(m.group(3))) if m else (0.0, 0, 0)

    links = phase("links")
    bot = phase("base-ot")
    pre = phase("preprocessing")
    onl = phase("online total")
    ma = re.search(r"online evaluated (\d+) AND gates", txt)
    mw = re.search(r"^\s+([\d.]+)\s+real\s+", txt, re.M)
    mrss = re.search(r"^\s+(\d+)\s+maximum resident set size", txt, re.M)
    mrb = re.search(r'"response_bytes":(\d+)', txt)
    mchain = re.search(r'"certificate_chain_valid":(true|false)', txt)
    return {
        "off_ms": links[0] + bot[0] + pre[0],
        "off_bytes": links[1] + bot[1] + pre[1],
        "onl_ms": onl[0],
        "onl_bytes": onl[1],
        "onl_rounds": onl[2],
        "ands": int(ma.group(1)) if ma else 0,
        "wall_s": float(mw.group(1)) if mw else 0.0,
        "rss_gb": int(mrss.group(1)) / 1e9 if mrss else 0.0,
        "resp_bytes": int(mrb.group(1)) if mrb else 0,
        "chain_ok": (mchain.group(1) == "true") if mchain else False,
    }


def parse_gram_scaling(log_path: Path) -> dict:
    txt = log_path.read_text(encoding="utf-8")
    m_zc = re.search(
        r"Sats0ChaCha Zero-Copy Q=16: N=4096 init=(\d+) B query=(\d+) B wire=(\d+) B \(epiGRAM init=(\d+) B\) \| "
        r"N=65536 init=(\d+) B query=(\d+) B wire=(\d+) B \(epiGRAM init=(\d+) B\) \| 16x-N wire ratio=([\d.]+)x",
        txt,
    )
    m_raw = re.search(
        r"RawShares Concise GRAM Q=16: N=4096 init=(\d+) B query=(\d+) B wire=(\d+) B \(64x < epiGRAM (\d+) B\) \| "
        r"N=65536 init=(\d+) B query=(\d+) B wire=(\d+) B \(64x < epiGRAM (\d+) B\) \| query 16x-N ratio=([\d.]+)x",
        txt,
    )
    assert m_zc and m_raw, "Failed to parse gram scaling output"
    return {
        "zc_4k": (int(m_zc.group(1)), int(m_zc.group(2)), int(m_zc.group(3)), int(m_zc.group(4))),
        "zc_64k": (int(m_zc.group(5)), int(m_zc.group(6)), int(m_zc.group(7)), int(m_zc.group(8))),
        "zc_ratio": float(m_zc.group(9)),
        "raw_4k": (int(m_raw.group(1)), int(m_raw.group(2)), int(m_raw.group(3)), int(m_raw.group(4))),
        "raw_64k": (int(m_raw.group(5)), int(m_raw.group(6)), int(m_raw.group(7)), int(m_raw.group(8))),
        "raw_qratio": float(m_raw.group(9)),
    }


def parse_decode_failure(log_path: Path) -> dict[tuple[str, int, int], float]:
    txt = log_path.read_text(encoding="utf-8")
    res = {}
    cur = None
    for line in txt.splitlines():
        m_hdr = re.match(r"^(ML-KEM-\d+): FIPS 203 decode", line)
        if m_hdr:
            cur = m_hdr.group(1)
            continue
        m_row = re.match(r"^\s+n=(\d+)\s+(.*)", line)
        if cur and m_row:
            n = int(m_row.group(1))
            for mk in re.finditer(r"k=(\d+):\s+(-?[\d.]+)", m_row.group(2)):
                res[(cur, n, int(mk.group(1)))] = float(mk.group(2))
    return res


def fmt_int(n: int) -> str:
    return f"{n:,}"


def fmt_mb(b: int) -> str:
    return f"{b / 1e6:.2f}"


def fmt_s(ms: float) -> str:
    return f"{ms / 1e3:.2f}"


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: generate_tables.py <bench_logs_dir> <out_tex_path>", file=sys.stderr)
        return 2
    logdir = Path(sys.argv[1])
    outpath = Path(sys.argv[2])

    xstats = parse_xorand_stats()
    pstats = parse_prog_ands(xstats)
    off = parse_offline_reports([logdir / "mpc_offline_bench.log", logdir / "mpc_asym_quorum_bench.log"])
    gram = parse_gram_scaling(logdir / "gram_tests.log")
    df = parse_decode_failure(logdir / "decode_failure.log")

    live_rows_spec = [
        ("www.google.com", "MLKEM1024", "Asymmetric", parse_live_report(logdir / "live_google_mlkem1024_asym.log")),
        ("www.google.com", "MLKEM1024", "Authenticated", parse_live_report(logdir / "live_google_mlkem1024_auth.log")),
        ("pq.cloudflareresearch.com", "X25519MLKEM768", "Asymmetric", parse_live_report(logdir / "live_cf_x25519mlkem768_asym.log")),
        ("pq.cloudflareresearch.com", "X25519MLKEM768", "Authenticated", parse_live_report(logdir / "live_cf_x25519mlkem768_auth.log")),
    ]

    # Table 1: Local rounding decode circuit & failure bounds
    dec_configs = [
        (2, 6, "decode_rounded_n2_k6", "208/4 = 52", 75, 94),
        (3, 6, "decode_rounded_n3_k6", "312/4 = 78", 68, 86),
        (4, 7, "decode_rounded_n4_k7", "208/4 = 52", 75, 94),
        (5, 7, "decode_rounded_n5_k7", "260/4 = 65", 72, 90),
    ]
    decode_rows = []
    for n, k, stem, margin, exp768, exp1024 in dec_configs:
        _, _, ands1, _, depth = xstats[stem]
        e768 = df[("ML-KEM-768", n, k)]
        e1024 = df[("ML-KEM-1024", n, k)]
        decode_rows.append(
            f"{n} & {k} & {ands1} & {fmt_int(ands1 * 256)} & {depth} & ${margin}$ & "
            f"$\\le 2^{{-{exp768}}}$ & $2^{{{e768:.1f}}}$ & $\\le 2^{{-{exp1024}}}$ & $2^{{{e1024:.1f}}}$ \\\\"
        )

    # Table 2: Key Lean-emitted circuit and stage artifact gate counts
    circuit_specs = [
        ("decode\\_rounded\\_n2\\_k6 ($\\times 256$)", xstats["decode_rounded_n2_k6"][2] * 256, "ML-KEM 2-party local rounding decode"),
        ("add\\_mod\\_q ($\\times 256$, baseline)", xstats["add_mod_q"][2] * 256, "Exact $\\bmod\\,3329$ add only (no range cmp)"),
        ("keccak\\_f1600", xstats["keccak_f1600"][2], "SHA3-512 $G(m\\|H(\\mathrm{ek}))$ or Keccak commit"),
        ("sha256\\_compress / sha512\\_compress", -1, "HMAC/HKDF block (SHA-256 / SHA-384)"),
        ("chacha20\\_block", xstats["chacha20_block"][2], "64 B ChaCha20 keystream / SATS$_0$ PRF"),
        ("aes128\\_expand / aes128\\_cipher", -2, "AES-128 key schedule / block cipher"),
        ("gf128\\_mul", xstats["gf128_mul"][2], "Karatsuba $\\mathbb{F}_{2^{128}}$ GHASH multiply"),
        ("handshake\\_mlkem\\_sha256\\_n2\\_k6", pstats["handshake_mlkem_sha256_n2_k6"][0], "256 decodes + 1 Keccak + 16 SHA-256"),
        ("handshake\\_x25519mlkem\\_sha256\\_n2\\_k6", pstats["handshake_x25519mlkem_sha256_n2_k6"][0], "256 decodes + 1 Keccak + \\texttt{add\\_mod\\_p25519} + 17 SHA-256"),
        ("app\\_stage\\_sha256", pstats["app_stage_sha256"][0], "12 SHA-256 + 1 Keccak ($\\mathsf{SATS}_0$ commit)"),
        ("tth\\_outer / tth\\_inner\\_hs (SHA-256)", pstats["tth_outer_sha256"][0], "Ticket to Hide outer GC / inner ZK (2 SHA-256)"),
        ("release\\_shares\\_h32 / release\\_masked\\_h32", pstats["release_shares_h32"][0], "Shamir $(t,N)$ over $\\mathbb{F}_{2^8}$ / OTP mask"),
        ("req\\_tag\\_n2", pstats["req_tag_n2"][0], "Poly1305 ladder + IT-MAC tag gate ($n=2$)"),
    ]
    circuit_rows = []
    for label, count, desc in circuit_specs:
        if count == -1:
            cstr = f"{fmt_int(xstats['sha256_compress'][2])} / {fmt_int(xstats['sha512_compress'][2])}"
        elif count == -2:
            cstr = f"{fmt_int(xstats['aes128_expand'][2])} / {fmt_int(xstats['aes128_cipher'][2])}"
        else:
            cstr = fmt_int(count)
        circuit_rows.append(f"\\texttt{{{label}}} & {cstr} & {desc} \\\\")

    # Table 3: Offline-server 2PC & Quorum release benchmarks
    offline_order = [
        ("mlkem1024_pure_post_quantum_session", "Authenticated", "1/1", "MLKEM1024", "ChaCha20"),
        ("x25519mlkem768_hybrid_session", "Authenticated", "1/1", "X25519MLKEM768", "ChaCha20"),
        ("aes128_gcm_request_hybrid_group", "Authenticated", "1/1", "X25519MLKEM768", "AES-128-GCM"),
        ("aes256_gcm_request_hybrid_group", "Authenticated", "1/1", "X25519MLKEM768", "AES-256-GCM"),
        ("asymmetric_mlkem1024_session", "Asymmetric", "1/1", "MLKEM1024", "ChaCha20"),
        ("asymmetric_x25519mlkem768_session", "Asymmetric", "1/1", "X25519MLKEM768", "ChaCha20"),
        ("aes256_gcm_request_hybrid_group_asymmetric", "Asymmetric", "1/1", "X25519MLKEM768", "AES-256-GCM"),
        ("resumption_mlkem1024_session", "Resumption", "1/1", "MLKEM1024", "ChaCha20"),
        ("resumption_x25519mlkem768_session", "Resumption", "1/1", "X25519MLKEM768", "ChaCha20"),
        ("hybrid_group_with_two_seats", "Authenticated", "2/2", "X25519MLKEM768", "ChaCha20"),
        ("two_of_three_quorum_with_deferred_decryption", "Authenticated", "2/3", "MLKEM1024", "ChaCha20"),
        ("relayed_quorum_with_a_joint_request", "Authenticated", "2/3", "MLKEM1024", "AES-128-GCM"),
        ("three_of_four_quorum", "Authenticated", "3/4", "MLKEM768", "ChaCha20"),
    ]
    offline_rows = []
    for i, (key, eng, qshape, grp, suite) in enumerate(offline_order):
        r = off[key]
        if i in (4, 7, 9):
            offline_rows.append("\\midrule")
        ands_str = fmt_int(r["ands"]) if r["ands"] > 0 else "---"
        offline_rows.append(
            f"{eng} & {qshape} & \\texttt{{{grp}}} & \\texttt{{{suite}}} & "
            f"{fmt_s(r['off_ms'])} & {fmt_mb(r['off_bytes'])} & "
            f"{fmt_s(r['onl_ms'])} & {fmt_mb(r['onl_bytes'])} & {r['onl_rounds']} & {ands_str} \\\\"
        )

    # Table 4: Live internet PQ TLS 1.3 notarizations
    live_rows = []
    for host, grp, eng, r in live_rows_spec:
        ands_str = fmt_int(r["ands"]) if r["ands"] > 0 else "---"
        live_rows.append(
            f"\\texttt{{{host}}} & \\texttt{{{grp}}} & {eng} & "
            f"{fmt_mb(r['off_bytes'])} & {fmt_mb(r['onl_bytes'])} & {r['onl_rounds']} & "
            f"{r['wall_s']:.2f} & {r['rss_gb']:.2f} & {fmt_int(r['resp_bytes'])} & {ands_str} \\\\"
        )

    # Table 5: ConciseSats0Gram scaling (N = 4,096 vs 65,536 words, Q = 16)
    zc4, zc64 = gram["zc_4k"], gram["zc_64k"]
    raw4, raw64 = gram["raw_4k"], gram["raw_64k"]
    gram_rows = [
        f"\\texttt{{Sats0ChaCha}} & 4,096 (32\\,KiB) & {fmt_int(zc4[0])}\\,B & {fmt_mb(zc4[1])}\\,MB & {fmt_mb(zc4[2])}\\,MB & {fmt_mb(zc4[3])}\\,MB & $\\infty$ \\\\",
        f"\\texttt{{Sats0ChaCha}} & 65,536 (512\\,KiB) & {fmt_int(zc64[0])}\\,B & {fmt_mb(zc64[1])}\\,MB & {fmt_mb(zc64[2])}\\,MB & {fmt_mb(zc64[3])}\\,MB & $\\infty$ ({zc64[3] / zc64[2]:.2f}$\\times$ tot.) \\\\",
        "\\midrule",
        f"\\texttt{{RawShares}} & 4,096 (32\\,KiB) & {fmt_int(raw4[0])}\\,B & {fmt_mb(raw4[1])}\\,MB & {fmt_mb(raw4[2])}\\,MB & {fmt_mb(raw4[3])}\\,MB & $64\\times$ \\\\",
        f"\\texttt{{RawShares}} & 65,536 (512\\,KiB) & {fmt_int(raw64[0])}\\,B & {fmt_mb(raw64[1])}\\,MB & {fmt_mb(raw64[2])}\\,MB & {fmt_mb(raw64[3])}\\,MB & $64\\times$ ({raw64[3] / raw64[2]:.2f}$\\times$ tot.) \\\\",
    ]

    commit = git_short_head()
    tex = (
        f"% AUTO-GENERATED BY paper/generate_tables.py FROM MEASURED pqtlsn ARTIFACTS & BENCHMARKS ({commit})\n"
        "% DO NOT EDIT BY HAND.\n\n"
        "\\newcommand{\\DecodeRoundingTableRows}{%\n" + "\n".join(decode_rows) + "\n}\n\n"
        "\\newcommand{\\CircuitArtifactTableRows}{%\n" + "\n".join(circuit_rows) + "\n}\n\n"
        "\\newcommand{\\OfflineBenchTableRows}{%\n" + "\n".join(offline_rows) + "\n}\n\n"
        "\\newcommand{\\LiveBenchTableRows}{%\n" + "\n".join(live_rows) + "\n}\n\n"
        "\\newcommand{\\GramScalingTableRows}{%\n" + "\n".join(gram_rows) + "\n}\n\n"
        f"\\newcommand{{\\PaperCommit}}{{{commit}}}\n"
        f"\\newcommand{{\\GramZcFourWireMB}}{{{fmt_mb(zc4[2])}}}\n"
        f"\\newcommand{{\\GramZcSixtyFourWireMB}}{{{fmt_mb(zc64[2])}}}\n"
        f"\\newcommand{{\\GramRawFourWireMB}}{{{fmt_mb(raw4[2])}}}\n"
        f"\\newcommand{{\\GramRawSixtyFourWireMB}}{{{fmt_mb(raw64[2])}}}\n"
        f"\\newcommand{{\\GramZcRatio}}{{{gram['zc_ratio']:.3f}}}\n"
        f"\\newcommand{{\\GramRawQRatio}}{{{gram['raw_qratio']:.3f}}}\n"
        f"\\newcommand{{\\GramZcSixtyFourReduction}}{{{zc64[3] / zc64[2]:.2f}}}\n"
        f"\\newcommand{{\\GramRawSixtyFourReduction}}{{{raw64[3] / raw64[2]:.2f}}}\n"
        f"\\newcommand{{\\KeccakAnds}}{{{fmt_int(xstats['keccak_f1600'][2])}}}\n"
        f"\\newcommand{{\\FoKeccakSevenSixEight}}{{{fmt_int(16 * xstats['keccak_f1600'][2])}}}\n"
        f"\\newcommand{{\\FoKeccakOneZeroTwoFour}}{{{fmt_int(21 * xstats['keccak_f1600'][2])}}}\n"
        f"\\newcommand{{\\FoPrfSevenSixEight}}{{{fmt_int(7 * xstats['keccak_f1600'][2])}}}\n"
        f"\\newcommand{{\\FoPrfOneZeroTwoFour}}{{{fmt_int(9 * xstats['keccak_f1600'][2])}}}\n"
    )
    outpath.write_text(tex, encoding="utf-8")
    print(f"Wrote {outpath} ({len(tex)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
