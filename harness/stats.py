"""Statistics of the preregistered analysis (docs/preregistration.md, section 9). Standard library only.

- wilson:   95% confidence interval of a proportion (good with small n and rates near 0 or 1)
- newcombe: 95% CI of the difference of two proportions (method 10, built from two Wilson intervals)
- fisher:   two-sided Fisher exact test for a 2x2 table
- holm:     Holm correction of several p-values (controls false positives across comparisons)
"""

from math import comb, sqrt

Z95 = 1.959963984540054


def wilson(k: int, n: int, z: float = Z95) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (max(0.0, centre - half), min(1.0, centre + half))


def newcombe(k1: int, n1: int, k2: int, n2: int) -> tuple[float, float, float]:
    """Difference p1 - p2 with its 95% CI: (difference, low, high)."""
    p1, p2 = k1 / n1, k2 / n2
    l1, u1 = wilson(k1, n1)
    l2, u2 = wilson(k2, n2)
    d = p1 - p2
    return (d, d - sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2), d + sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2))


def fisher(k1: int, n1: int, k2: int, n2: int) -> float:
    """Two-sided p-value: probability of a table at least as extreme as the observed one."""
    total_k, total_n = k1 + k2, n1 + n2

    def prob(x: int) -> float:
        return comb(n1, x) * comb(n2, total_k - x) / comb(total_n, total_k)

    observed = prob(k1)
    lo, hi = max(0, total_k - n2), min(n1, total_k)
    return min(1.0, sum(p for x in range(lo, hi + 1) if (p := prob(x)) <= observed * (1 + 1e-7)))


def holm(pvalues: list[float]) -> list[float]:
    """Holm-adjusted p-values, in the same order as given."""
    m = len(pvalues)
    order = sorted(range(m), key=lambda i: pvalues[i])
    adjusted = [0.0] * m
    running = 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * pvalues[i]))
        adjusted[i] = running
    return adjusted
