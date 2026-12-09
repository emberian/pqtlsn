#!/usr/bin/env python3
"""Concrete attack-cost estimates for the Ferret LPN parameters of pqtlsn-crypto::ot::ferret.

Binary LPN with regular noise, (N samples, dimension k, t noise positions in t equal blocks).
Regular noise is first reduced to exact noise, (N, k, t) -> (N - t, k - t, t), as in Liu, Wang,
Yang, Yu, "The Hardness of LPN over Any Integer Ring and Field for PCG Applications", ePrint
2022/712, Sec. 5.1. Then:

* Pooled Gauss / Prange: 1 / Pr[k random coordinates are noise-free] iterations of k^2.8
  (their formula; it reproduces their Table 3 F_2 'Gauss' column, e.g. 104 for (2^20, 32771, 1419)).
* Stern ISD with optimised (p, l). It is 4 to 10 bits *below* their 'ISD' column on their
  parameter sets, so it errs on the attacker's side.
* Grover-accelerated Prange: square root of the iteration count, same per-iteration cost.

The algebraic attacks on regular syndrome decoding are not modelled here: `rsd_algebraic.py`
beside this file gives the refined hybrid attack, classical and with Grover over its guesses, or
run the estimator of Kim, Kim, Lee, Lee, "Regular Syndrome Decoding Is Easier Than Previously
Estimated" (ePrint 2026/2563, https://github.com/ho-chang/RSD_ReEstimate):

    gcc -O3 -fopenmp -std=c11 findPar.c -lm -o rsd
    OMP_NUM_THREADS=8 ./rsd 1048576 65536 2048 1 0.5     # SETUP
    OMP_NUM_THREADS=8 ./rsd 2097152 524288 512 1 0.5     # MAIN

(binary field, xi(N) = 0.5 N as in their Sec. 5; it reproduces their 98.38 for Ferret's own
(609728, 36288, 1269)).
"""
import sys
from math import lgamma, log, log2


def lb(n, r):
    if r < 0 or r > n:
        return float("-inf")
    return (lgamma(n + 1) - lgamma(r + 1) - lgamma(n - r + 1)) / log(2)


def prange_iterations(n, k, t):
    return lb(n, k) - lb(n - t, k)


def gauss(n, k, t, omega=2.8):
    return prange_iterations(n, k, t) + omega * log2(k)


def quantum_prange(n, k, t, omega=2.8):
    return prange_iterations(n, k, t) / 2 + omega * log2(k)


def stern(n, k, t):
    r = n - k
    best = (float("inf"), None)
    for p in range(0, 13, 2):
        for l in range(0, 80, 2):
            if r - l < t - p or t - p < 0:
                continue
            L = lb(k // 2, p // 2)
            succ = 2 * L + lb(r - l, t - p) - lb(n, t)
            per_iter = log2(2 ** (2 * log2(r) + log2(n) - log2(log2(r))) + 2 * 2**L * (p // 2 + 1) + 2 ** (2 * L - l) * (t - p + 1) * max(1, p))
            if per_iter - succ < best[0]:
                best = (per_iter - succ, (p, l))
    return best


SETS = {
    "SETUP": (1 << 20, 1 << 16, 2048),
    "MAIN": (1 << 21, 1 << 19, 512),
    # calibration rows from Liu-Wang-Yang-Yu Table 3 (binary field): Gauss 104 / ISD 97 and 101 / 92
    "LWYY (2^20, 32771, 1419)": (1 << 20, 32771, 1419),
    "LWYY (2^18, 15336, 760)": (1 << 18, 15336, 760),
    "Ferret setup (CCS 2020)": (609728, 36288, 1269),
}

if __name__ == "__main__":
    for name, (N, k, t) in SETS.items():
        n2, k2 = N - t, k - t
        s = stern(n2, k2, t)
        print(
            f"{name:28s} N={N} k={k} t={t}: Gauss {gauss(n2, k2, t):6.1f}  Stern {s[0]:6.1f} (p, l)={s[1]}  "
            f"quantum Prange {quantum_prange(n2, k2, t):6.1f}"
        )
    sys.exit(0)
