"""shor_core.py - the parts of Shor's algorithm that need no quantum library.

    classical post-processing   factors_from_bitstring, factors_from_period
    theory                      theory_distribution, theory_success_rate (exact, any N and a)
    statistics                  chi_square_pooled
    N = 15 reference            PATTERNS, apply_pattern (hand-compiled SWAP/X gates, see below)

The circuit builder (src/q1_circuit.py) does NOT use this module's classical_order or the N = 15 patterns.
classical_order is used only to draw the theory curve that measured counts are compared with.

N = 15 reference patterns
-------------------------
Multiplying the 4-bit work register by m (mod 15) is a fixed list of SWAP and X gates. They are kept as an
independent reference: a test checks that the generic circuit of src/q1_circuit.py agrees with them. A pattern
computes (m * x) mod 15 for x = 1..14; the patterns that use X gates (m = 7, 11, 13, 14) swap 0 and 15, which
Shor's circuit never reaches (the work register starts at 1). Every pattern is a permutation of 0..15.
"""
from __future__ import annotations

import math
from fractions import Fraction

N15 = 15
N_WORK = 4
UNITS = (1, 2, 4, 7, 8, 11, 13, 14)
COPRIME_A = (2, 4, 7, 8, 11, 13, 14)

_ROT_LEFT = [("swap", 2, 3), ("swap", 1, 2), ("swap", 0, 1)]     # x2 mod 15
_ROT_RIGHT = [("swap", 0, 1), ("swap", 1, 2), ("swap", 2, 3)]    # x8 mod 15
_ROT_TWO = [("swap", 1, 3), ("swap", 0, 2)]                      # x4 mod 15
_COMPLEMENT = [("x", q) for q in range(N_WORK)]                  # x14 mod 15 (15 - x)

PATTERNS = {
    1: [],
    2: _ROT_LEFT,
    4: _ROT_TWO,
    8: _ROT_RIGHT,
    7: _ROT_RIGHT + _COMPLEMENT,
    11: _ROT_TWO + _COMPLEMENT,
    13: _ROT_LEFT + _COMPLEMENT,
    14: _COMPLEMENT,
}


def apply_pattern(pattern: list, value: int) -> int:
    """Run a gate pattern on a 4-bit integer (qubit 0 = least significant bit)."""
    for op in pattern:
        if op[0] == "swap":
            _, i, j = op
            if ((value >> i) & 1) != ((value >> j) & 1):
                value ^= (1 << i) | (1 << j)
        else:
            value ^= 1 << op[1]
    return value


def multiplier_for(a: int, power: int) -> int:
    """a^power mod 15, for the N = 15 reference patterns."""
    if math.gcd(a, N15) != 1:
        raise ValueError(f"a={a} shares a factor with {N15}; the factors are already known")
    return pow(a, power, N15)


# ----------------------------------------------------------------------------- post-processing
def classical_order(a: int, n: int) -> int:
    """Smallest r > 0 with a^r = 1 (mod n). Used only to build the theory curve."""
    x = 1
    for r in range(1, n + 1):
        x = (x * a) % n
        if x == 1:
            return r
    raise ValueError(f"a={a} has no order mod {n}")


def factors_from_period(r: int, a: int, n: int):
    """Turn a guessed period r into two factors of n, or None if r is unusable."""
    if r <= 0 or r % 2 != 0 or pow(a, r, n) != 1:
        return None
    x = pow(a, r // 2, n)
    if x == n - 1:
        return None
    for f in (math.gcd(x - 1, n), math.gcd(x + 1, n)):
        if f not in (1, n):
            return tuple(sorted((f, n // f)))
    return None


def factors_from_bitstring(bitstring: str, a: int, n: int = N15, n_count: int | None = None):
    """Measured counting-register bitstring -> factors of n, or None (continued fractions, then gcd)."""
    n_count = n_count or len(bitstring)
    phase = int(bitstring, 2) / 2 ** n_count
    r = Fraction(phase).limit_denominator(n).denominator
    return factors_from_period(r, a, n)


# ----------------------------------------------------------------------------- theory
def theory_distribution(a: int, n: int, n_count: int) -> dict:
    """Exact ideal probability of every counting-register outcome y = 0 .. 2^n_count - 1.

    With the work register starting at |1>, the eigenphases of the multiplication by a are s/r for
    s = 0..r-1 (r = order of a mod n), each with weight 1/r, so
        P(y) = (1/r) * sum_s | (1/M) sum_x exp(2 pi i x (s/r - y/M)) |^2        (M = 2^n_count).
    """
    r = classical_order(a, n)
    size = 2 ** n_count
    probabilities = {}
    for y in range(size):
        total = 0.0
        for s in range(r):
            delta = s / r - y / size
            if abs(delta - round(delta)) < 1e-12:
                total += 1.0
            else:
                total += (math.sin(math.pi * size * delta) / (size * math.sin(math.pi * delta))) ** 2
        probabilities[y] = total / r
    return probabilities


def theory_success_rate(a: int, n: int, n_count: int) -> float:
    """Chance that one ideal shot gives factors, using the same post-processing as a real run."""
    return sum(p for y, p in theory_distribution(a, n, n_count).items()
               if factors_from_bitstring(format(y, f"0{n_count}b"), a, n, n_count))


# ----------------------------------------------------------------------------- statistics
def chi_square_pooled(counts: dict, theory: dict, shots: int, min_expected: float = 5.0) -> dict:
    """Pearson chi-square of measured counts against the theory, pooling cells with expected count < min_expected.

    counts: {bitstring: count}; theory: {outcome integer: probability}.
    If the pooled cell is effectively impossible (expected < 1e-9) but was observed, the result has
    chi_square None, p_value 0.0 and impossible_outcome_shots > 0.
    """
    observed = {int(b, 2): c for b, c in counts.items()}
    cells, pooled_expected, pooled_observed = [], 0.0, 0
    for y, p in theory.items():
        expected, seen = shots * p, observed.get(y, 0)
        if expected >= min_expected:
            cells.append((seen, expected))
        else:
            pooled_expected += expected
            pooled_observed += seen
    if pooled_expected < 1e-9:
        if pooled_observed > 0:
            return {"chi_square": None, "dof": max(len(cells) - 1, 0), "p_value": 0.0, "cells": len(cells),
                    "impossible_outcome_shots": pooled_observed}
    else:
        cells.append((pooled_observed, pooled_expected))
    chi2 = sum((seen - expected) ** 2 / expected for seen, expected in cells)
    dof = len(cells) - 1
    from scipy.stats import chi2 as chi2_dist          # scipy comes with qiskit
    return {"chi_square": float(chi2), "dof": dof, "p_value": float(chi2_dist.sf(chi2, dof)) if dof > 0 else None,
            "cells": len(cells), "impossible_outcome_shots": 0}
