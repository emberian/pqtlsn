# Decoding ML-KEM message bits from locally rounded additive shares (Coron, Gerard, Montoya,
# Zeitoun, ePrint 2021/1314, Algorithm 13): exhaustive check of the rounding bound for two shares,
# and the failure probability per decapsulation for n shares and k rounding bits, estimated as FIPS 203
# estimates its own: the compression errors are independent uniform noise and the 256 k products
# independent terms. lean-games/PqTlsnGames/DecodeFailure.lean proves a bound without that assumption,
# for every public matrix: 2^-75 (ML-KEM-768, two shares) against the 2^-143 printed here.
#
# Each of n parties rounds its share w_i to round(2^k w_i / q) mod 2^k; the k-bit sum is
# 2^k w / q + eps (mod 2^k) with |eps| <= n/2, so the rounded decode equals the FIPS 203 decode
# whenever w is farther than n q / 2^(k+1) from both boundaries q/4 and 3q/4
# (lean/PqTlsn/LocalRounding.lean proves this for n = 2..5 at the k chosen here).
# A decapsulation fails if any of its 256 coefficients has |noise| >= q/4 - n q / 2^(k+1).
#
# The noise is FIPS 203's: e r + s (e1 + c_u) + e2 + c_v with s, e, r, e1, e2 from CBD_eta and
# c_u, c_v the compression errors (modelled as above). Key generation samples s and e inside the sharing,
# so this law holds for any number of parties.
import math
import numpy as np

q = 3329


def dec(w):
    return (q < 4 * w) & (4 * w < 3 * q)


def exhaustive_two_shares():
    w1 = np.arange(q)[:, None]
    w2 = np.arange(q)[None, :]
    w = (w1 + w2) % q
    out = {}
    for k in range(3, 11):
        M = 1 << k
        r = lambda x: ((2 * M * x + q) // (2 * q)) % M
        u = (r(w1) + r(w2)) % M
        bit = ((u >> (k - 1)) ^ (u >> (k - 2))) & 1
        bad = bit != dec(w)
        d = np.minimum(np.abs(4 * w - q), np.abs(4 * w - 3 * q)) / 4.0
        worst = float(d[bad].max()) if bad.any() else 0.0
        out[k] = worst
        print(f"k={k:2d}  disagreements={int(bad.sum()):8d}/{q*q}  farthest disagreement from a boundary={worst:7.2f}  bound n q/2^(k+1)={2*q/(2*M):7.2f}")
        assert worst <= q / M, "the two-share bound q/2^k is violated"
    return out


def cbd(eta):
    d = {}
    for a in range(eta + 1):
        for b in range(eta + 1):
            d[a - b] = d.get(a - b, 0) + math.comb(eta, a) * math.comb(eta, b) / 4 ** eta
    return d


def comp_err(dbits):
    d = {}
    for x in range(q):
        c = ((x << dbits) + q // 2) // q % (1 << dbits)
        y = (c * q + (1 << (dbits - 1))) >> dbits
        e = (y - x) % q
        e = e - q if e > q // 2 else e
        d[e] = d.get(e, 0) + 1 / q
    return d


def add(a, b):
    o = {}
    for x, p in a.items():
        for y, r in b.items():
            o[x + y] = o.get(x + y, 0) + p * r
    return o


def mul(a, b):
    o = {}
    for x, p in a.items():
        for y, r in b.items():
            o[x * y] = o.get(x * y, 0) + p * r
    return o


B = 4000  # support [-B, B]; the clipped mass is reported and counted as failure


def arr(d):
    a = np.zeros(2 * B + 1)
    for x, p in d.items():
        a[x + B] += p
    return a, 0.0


def conv(x, y):
    (a, la), (b, lb) = x, y
    full = np.convolve(a, b)
    lost = full[:B].sum() + full[3 * B + 1:].sum()
    return full[B:3 * B + 1], la + lb + lost


def power(x, n):
    out, base = None, x
    while n:
        if n & 1:
            out = base if out is None else conv(out, base)
        n >>= 1
        if n:
            base = conv(base, base)
    return out


def noise(k, eta1, eta2, du, dv):
    term = add(mul(cbd(eta1), cbd(eta1)), mul(cbd(eta1), add(cbd(eta2), comp_err(du))))
    return conv(power(arr(term), 256 * k), arr(add(cbd(eta2), comp_err(dv))))


def fail_log2(D, threshold):
    a, lost = D
    t = math.ceil(threshold)
    p = a[: B - t + 1].sum() + a[B + t:].sum() + lost
    return math.log2(256 * p) if p > 0 else float("-inf")


if __name__ == "__main__":
    print("Two shares, every pair (w1, w2):")
    exhaustive_two_shares()
    print()
    target = -128
    for name, (rank, eta1, eta2, du, dv) in {"ML-KEM-768": (3, 2, 2, 10, 4), "ML-KEM-1024": (4, 2, 2, 11, 5)}.items():
        D = noise(rank, eta1, eta2, du, dv)
        print(f"{name}: FIPS 203 decode, log2 failure per decapsulation = {fail_log2(D, q / 4):.1f}")
        for n in range(2, 7):
            row, chosen = [], None
            for kbits in range(5, 12):
                f = fail_log2(D, q / 4 - n * q / 2 ** (kbits + 1))
                row.append(f"k={kbits}: {f:7.1f}")
                if chosen is None and f <= target:
                    chosen = kbits
            print(f"  n={n}  " + "  ".join(row) + f"   -> smallest k with <= 2^{target}: {chosen}")
