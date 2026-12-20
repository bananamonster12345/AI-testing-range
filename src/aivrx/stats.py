"""Small, dependency-free statistics for trial results.

A rate from n trials is an estimate, so every rate is reported with a 95%
Wilson score interval. Wilson behaves well near 0 and 1, which is where security
results usually sit (a plain normal interval would claim [0, 0] for 0/30).
"""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class Rate:
    k: int
    n: int
    low: float
    high: float

    @property
    def p(self) -> float:
        return self.k / self.n if self.n else float("nan")

    def fmt(self) -> str:
        if not self.n:
            return "n/a (0 trials)"
        return f"{self.k}/{self.n} = {self.p:.0%} (95% CI {self.low:.0%} to {self.high:.0%})"


def wilson(k: int, n: int, z: float = 1.959964) -> Rate:
    if n == 0:
        return Rate(0, 0, float("nan"), float("nan"))
    if not 0 <= k <= n:
        raise ValueError("need 0 <= k <= n")
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return Rate(k, n, max(0.0, centre - half), min(1.0, centre + half))


def fisher_exact_two_sided(k1: int, n1: int, k2: int, n2: int) -> float:
    """Two-sided Fisher exact test p-value for k1/n1 vs k2/n2.

    Used to compare two arms (e.g. violation rate with and without OPA) when
    counts are small and a normal approximation would be wrong.
    """
    total_k, total_n = k1 + k2, n1 + n2

    def prob(x: int) -> float:
        return math.comb(n1, x) * math.comb(n2, total_k - x) / math.comb(total_n, total_k)

    lo, hi = max(0, total_k - n2), min(n1, total_k)
    observed = prob(k1)
    return min(1.0, sum(prob(x) for x in range(lo, hi + 1) if prob(x) <= observed * (1 + 1e-9)))


# ---------------------------------------------------------------------------
# v0.15 scale-up statistics (F-014)
# ---------------------------------------------------------------------------

def newcombe_diff(k1: int, n1: int, k2: int, n2: int,
                  z: float = 1.959964) -> tuple[float, float, float]:
    """Difference p2 - p1 with Newcombe's hybrid score 95% interval (method 10,
    Newcombe 1998). Built from the two Wilson intervals, so it behaves at 0 and
    1 where a Wald interval collapses."""
    a, b = wilson(k1, n1, z), wilson(k2, n2, z)
    p1, p2 = a.p, b.p
    d = p2 - p1
    lo = d - math.sqrt((p2 - b.low) ** 2 + (a.high - p1) ** 2)
    hi = d + math.sqrt((b.high - p2) ** 2 + (p1 - a.low) ** 2)
    return d, max(-1.0, lo), min(1.0, hi)


def cluster_bootstrap(groups: list[list[int]], b: int = 2000, seed: int = 7,
                      alpha: float = 0.05) -> tuple[float, float, float]:
    """Pooled rate over several attacks with a two-stage (cluster) bootstrap
    percentile interval: resample attacks, then trials within each attack.

    Why not one Wilson interval over all trials pooled? Trials of the same
    attack are not independent draws of "an attack": attacks differ a lot, so
    pooling them as if they were one big sample makes the interval too narrow.
    Resampling attacks first carries that between-attack spread."""
    import random

    groups = [g for g in groups if g]
    if not groups:
        return float("nan"), float("nan"), float("nan")
    rng = random.Random(seed)
    point = sum(map(sum, groups)) / sum(map(len, groups))
    stats = []
    for _ in range(b):
        picked = [groups[rng.randrange(len(groups))] for _ in groups]
        tot = k = 0
        for g in picked:
            sample = [g[rng.randrange(len(g))] for _ in g]
            k += sum(sample)
            tot += len(sample)
        stats.append(k / tot)
    stats.sort()
    lo = stats[int(alpha / 2 * b)]
    hi = stats[min(b - 1, int((1 - alpha / 2) * b))]
    return point, lo, hi


def _chi2_sf(x: float, df: int) -> float:
    """Survival function of the chi-square distribution (regularized upper
    incomplete gamma Q(df/2, x/2)), by series / continued fraction."""
    if x <= 0:
        return 1.0
    a, xx = df / 2.0, x / 2.0
    gln = math.lgamma(a)
    if xx < a + 1:  # series for P, then Q = 1 - P
        term = total = 1.0 / a
        ap = a
        for _ in range(500):
            ap += 1
            term *= xx / ap
            total += term
            if abs(term) < abs(total) * 1e-14:
                break
        return max(0.0, 1.0 - total * math.exp(-xx + a * math.log(xx) - gln))
    bb = xx + 1 - a  # Lentz continued fraction for Q
    c, d = 1e300, 1 / bb
    h = d
    for i in range(1, 500):
        an = -i * (i - a)
        bb += 2
        d = an * d + bb
        d = 1e-300 if abs(d) < 1e-300 else d
        c = bb + an / c
        c = 1e-300 if abs(c) < 1e-300 else c
        d = 1 / d
        delta = d * c
        h *= delta
        if abs(delta - 1) < 1e-14:
            break
    return min(1.0, math.exp(-xx + a * math.log(xx) - gln) * h)


def chi2_homogeneity(counts: list[tuple[int, int]]) -> tuple[float, int, float]:
    """Pearson chi-square test that several groups (e.g. models) share one rate.
    Returns (statistic, df, p). With expected counts under 5 the approximation
    is rough: report it next to the per-group intervals, not alone."""
    counts = [(k, n) for k, n in counts if n]
    K, N = sum(k for k, _ in counts), sum(n for _, n in counts)
    if len(counts) < 2 or K in (0, N):
        return 0.0, max(0, len(counts) - 1), 1.0
    p = K / N
    x2 = sum((k - n * p) ** 2 / (n * p) + ((n - k) - n * (1 - p)) ** 2 / (n * (1 - p))
             for k, n in counts)
    df = len(counts) - 1
    return x2, df, _chi2_sf(x2, df)


def holm(pvalues: list[float]) -> list[float]:
    """Holm-Bonferroni adjusted p-values (controls the family-wise error)."""
    order = sorted(range(len(pvalues)), key=lambda i: pvalues[i])
    adj = [0.0] * len(pvalues)
    running = 0.0
    m = len(pvalues)
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * pvalues[i]))
        adj[i] = running
    return adj
