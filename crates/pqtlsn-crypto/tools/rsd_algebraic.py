#!/usr/bin/env python3
"""The refined hybrid algebraic attack on binary regular syndrome decoding, classical and with
Grover over its guesses, for the Ferret parameters of pqtlsn-crypto::ot::ferret.

Classical: the cost model of Kim, Kim, Lee, Lee, "Regular Syndrome Decoding Is Easier Than
Previously Estimated" (ePrint 2026/2563; their `findPar.c`, https://github.com/ho-chang/RSD_ReEstimate),
binary field, xi(N) = 0.5 N, c_mm = 2.8, searched over their family eta_pre = n2 - 1. This is a
vectorised port of findPar.c (by the GLM audit of this repository, kept here so that the numbers
in ferret.rs can be reproduced without the C tool); it gives findPar's 98.38 for Ferret's own
setup set (609728, 36288, 1269) and its 163.45 for (2^20, 2^16, 2048).

Quantum: the attack guesses noise-free positions in two stages (success probabilities p1 for the
first-stage guess, p for both) and runs linear algebra per guess:

    classical  (T1 + T2) / p1 + (T31 + T32) / p
    quantum    (T1 + T2) / sqrt(p1) + (T31 + T32) / sqrt(p)

i.e. Grover search over each guessing loop with the per-guess work unchanged (nested search:
sqrt(N1) C1 + sqrt(N1 N2) C2). This is the model of Bernstein, "Grover vs. McEliece" (PQCrypto
2010) for quantum information-set decoding and of Bernstein and Yang, "Asymptotically faster
quantum algorithms to solve multivariate quadratic equations" (PQCrypto 2018, ePrint 2017/1201,
GroverXL) for guess-then-linearise algebraic attacks; it charges nothing for running the linear
algebra as a reversible circuit or for the memory it addresses, so it favours the attacker.

Usage:
    python3 rsd_algebraic.py N k t      # one set, both costs
    python3 rsd_algebraic.py            # the sets in ferret.rs, and Ferret's own for scale
"""
import sys

import numpy as np

C_MM = 2.8


def l2(x):
    x = np.asarray(x, dtype=np.float64)
    return np.where(x > 0, np.log2(np.maximum(x, 1e-300)), -np.inf)


def choose2(x):
    x = np.asarray(x, dtype=np.float64)
    return np.where(x >= 2, x * (x - 1) / 2.0, 0.0)


def com_ge(m, n):
    """log2 of Gaussian elimination on m equations in n unknowns, binary (findPar's comGE)."""
    m = np.asarray(m, dtype=np.float64)
    n = np.asarray(n, dtype=np.float64)
    t1 = l2(m) + l2(n) + l2(np.minimum(m, n))
    t2 = C_MM * l2(np.maximum(m, n))
    with np.errstate(divide="ignore", invalid="ignore"):
        t3 = np.where(m > 2, 2 * l2(m) + l2(n) - np.log2(np.log2(np.maximum(m, 3))), np.inf)
    return np.where((m > 0) & (n > 0), np.minimum(np.minimum(t1, t2), t3), np.inf)


class Instance:
    def __init__(self, n, k, h):
        cut = n % h
        self.n, self.k, self.h = n - cut, k - cut, h
        n, k, h = self.n, self.k, self.h
        self.beta = beta = n // h
        self.omega = (n - k) // h + 1
        flin = (n - k) % h
        eta = np.arange(0, k + 1, dtype=np.float64)
        mu = np.floor(eta / h)
        f = eta - mu * h
        a1, a0 = 1 - (mu + 1) / beta, 1 - mu / beta
        self.logp = np.where((a1 > 0) & (a0 > 0), f * np.log2(np.maximum(a1, 1e-300)) + (h - f) * np.log2(np.maximum(a0, 1e-300)), -np.inf)
        t = beta - mu - self.omega - 1
        self.D = np.where(f + flin <= h, h * choose2(t) + (h - f - flin) * t, h * choose2(t) + (h - f - flin) * (t - 1))
        self.m = f * choose2(beta - mu - 1) + (h - f) * choose2(beta - mu)
        self.gamma = choose2(eta)
        self.zeta = f * choose2(mu + 1) + (h - f) * choose2(mu)

    def cost(self, e1, e, epre, quantum):
        """log2 cost at (eta1, eta, eta_pre), equal-shape integer arrays; inf where infeasible."""
        n, k, h, beta = self.n, self.k, self.h, self.beta
        e1, e, epre = (np.asarray(x, dtype=np.int64) for x in (e1, e, epre))
        ok = (e1 >= 0) & (e >= e1) & (epre >= 1) & (np.ceil(((n - k) + e + epre + h) / h) <= beta)
        D2 = self.D[e]
        d2 = D2 - self.zeta[epre]
        n2 = k - h - e
        ok &= (d2 >= 0) & (n2 > 0) & (n2 > epre)
        N2pp = choose2(n2) + n2 - self.gamma[epre] - d2 - epre
        m2pp = self.m[e] - self.gamma[epre] - d2 - epre
        ok &= (N2pp > 0) & (m2pp > 0)
        xi = np.floor(0.5 * N2pp)
        ok &= ~((n2 != epre) & ((m2pp - N2pp) < xi))
        p2, p1 = self.logp[e], self.logp[e1]
        ok &= np.isfinite(p2) & np.isfinite(p1)
        hm2pp = N2pp + xi
        T32 = com_ge(hm2pp, N2pp)
        D1 = self.D[e1]
        d1 = D1 - self.zeta[epre]
        n1 = k - h - e1
        ok &= (D1 >= 0) & (n1 > 0)
        N1 = choose2(n1) + n1
        m1 = self.m[e1]
        tau = (m1 - D1) - (self.m[e] - D2)
        ok &= (m1 > 0) & (tau >= 0)
        hm1 = hm2pp + epre + tau + self.gamma[epre] + d1
        T11 = np.logaddexp2(com_ge(n - k, n - e1 - h), l2((n - k) * (n - e1)))
        T12 = np.logaddexp2(l2(D1), l2(hm1 - D1) + 2 * l2(n1 + 1))
        T2 = com_ge(hm1 - D1, N1 - D1)
        T31 = l2(hm2pp + epre) + l2(k - e1 + 1) + l2(e - e1)
        first = np.logaddexp2(np.logaddexp2(T11, T12), T2)
        second = np.logaddexp2(T31, T32)
        div = 0.5 if quantum else 1.0
        c = np.logaddexp2(first - div * p1, second - div * p2)
        # findPar's single-stage variant, when the first stage alone is overdetermined.
        sT2 = com_ge(m1 - D1, N1 - D1)
        s = np.logaddexp2(np.logaddexp2(T11, np.logaddexp2(l2(D1), l2(m1 - D1) + 2 * l2(n1 + 1))), sT2) - div * p1
        c = np.where(ok & (m1 >= N1), np.minimum(c, s), c)
        return np.where(ok & np.isfinite(T2) & np.isfinite(T32), c, np.inf)


def minimise(inst, quantum):
    """Minimum over the tool's family eta_pre = k - h - eta - 1: a grid over eta (and eta1 for
    each), then a local search with shrinking steps."""
    k, h = inst.k, inst.h
    fam = lambda e1, e: inst.cost(e1, np.full_like(e1, e), np.full_like(e1, k - h - e - 1), quantum)

    def best_e1(e, div):
        e1s = np.arange(0, e + 1, max(1, (e + 1) // div), dtype=np.int64)
        c = fam(e1s, e)
        i = int(np.argmin(c))
        return float(c[i]), int(e1s[i])

    etas = np.arange(2, k - h - 1, dtype=np.int64)
    best = (np.inf, None)
    for e in etas[:: max(1, len(etas) // 256)]:
        v, e1 = best_e1(int(e), 1024)
        if v < best[0]:
            best = (v, (e1, int(e)))
    v, (e1, e) = best
    for step in [max(1, len(etas) // 1024), max(1, len(etas) // 8192), max(1, h // 8), 1]:
        improved = True
        while improved:
            improved = False
            for de in (step, -step):
                if 2 <= e + de <= k - h - 2:
                    vv, ee1 = best_e1(e + de, 8192)
                    if vv < v - 1e-9:
                        v, e1, e, improved = vv, ee1, e + de, True
    return v, (e1, e, k - h - e - 1)


def report(name, n, k, t):
    inst = Instance(n, k, t)
    c, cp = minimise(inst, quantum=False)
    q, qp = minimise(inst, quantum=True)
    print(f"{name:12s} (N={n}, k={k}, t={t}, block {n // t}): (i) classical 2^{c:.1f} at {cp}; "
          f"(ii) Grover on the guessing 2^{q:.1f} at {qp}; (iii) square root of (i) 2^{c / 2:.1f}")


if __name__ == "__main__":
    if len(sys.argv) == 4:
        n, k, t = map(int, sys.argv[1:])
        report("set", n, k, t)
    else:
        report("SETUP", 1 << 20, 1 << 16, 2048)
        report("MAIN", 1 << 21, 1 << 19, 512)
        report("Ferret own", 609728, 36288, 1269)
