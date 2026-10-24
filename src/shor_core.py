"""shor_core.py - the parts of Shor's algorithm for N = 15 that need no quantum library.

Used by src/q1_shor_n15.py (the circuit) and by the tests. Keeping them separate means the gate
patterns and the classical post-processing can be checked against plain arithmetic.

Gate patterns
-------------
Multiplying the 4-bit work register by m (mod 15) is a fixed list of SWAP and X gates. PATTERNS holds that
list as data: ("swap", i, j) or ("x", i). Qubit 0 is the least significant bit. m must be one of UNITS
(the numbers coprime to 15). apply_pattern() runs a pattern on an ordinary integer, so a test can check
that every pattern really computes (m * x) mod 15.

A pattern computes (m * x) mod 15 for the states 1..14. The two states 0 and 15 are not reachable in Shor's
circuit (the work register starts at 1 and multiplying by a number coprime to 15 never gives 0), and the patterns
that use the X gates (m = 7, 11, 13, 14) swap 0 and 15. Every pattern is a permutation of 0..15, so the gate is
unitary.

The multiplier for the k-th counting qubit is a^(2^k) mod 15. Computing that number is classical
pre-processing that every Shor circuit needs; the multiplication itself is done by the gates.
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
    """The number the work register is multiplied by for U^power: a^power mod 15."""
    if math.gcd(a, N15) != 1:
        raise ValueError(f"a={a} shares a factor with {N15}; the factors are already known")
    return pow(a, power, N15)


def classical_order(a: int, n: int = N15) -> int:
    """Smallest r > 0 with a^r = 1 (mod n). Used only to build the theory curve, never to find factors."""
    x = 1
    for r in range(1, n + 1):
        x = (x * a) % n
        if x == 1:
            return r
    raise ValueError(f"a={a} has no order mod {n}")


def factors_from_period(r: int, a: int, n: int = N15):
    """Turn a guessed period r into the two factors of n, or None if r is unusable."""
    if r <= 0 or r % 2 != 0 or pow(a, r, n) != 1:
        return None
    x = pow(a, r // 2, n)
    if x == n - 1:
        return None
    for f in (math.gcd(x - 1, n), math.gcd(x + 1, n)):
        if f not in (1, n):
            return tuple(sorted((f, n // f)))
    return None


def factors_from_bitstring(bitstring: str, a: int, n: int = N15, n_count: int = 4):
    """Measured counting-register bitstring -> factors of n, or None."""
    phase = int(bitstring, 2) / 2 ** n_count
    r = Fraction(phase).limit_denominator(n).denominator
    return factors_from_period(r, a, n)


def theory_distribution(a: int, n_count: int = 4, n: int = N15):
    """Ideal outcome probabilities {outcome integer: probability} when the period r divides 2^n_count.

    Returns None if r does not divide 2^n_count (then the ideal curve is not a few equal peaks).
    """
    r = classical_order(a, n)
    size = 2 ** n_count
    if size % r != 0:
        return None
    step = size // r
    return {k * step: 1.0 / r for k in range(r)}


def theory_success_rate(a: int, n_count: int = 4, n: int = N15):
    """Chance that one ideal shot gives the factors, using the same post-processing as the run."""
    theory = theory_distribution(a, n_count, n)
    if theory is None:
        return None
    return sum(p for outcome, p in theory.items()
               if factors_from_bitstring(format(outcome, f"0{n_count}b"), a, n, n_count))


def chi_square_vs_theory(counts: dict, theory: dict, shots: int) -> dict:
    """Pearson chi-square of measured counts against an ideal distribution.

    counts: {bitstring: count}. theory: {outcome integer: probability}.
    Outcomes outside the theory (probability 0) are reported in "unexpected_outcomes"; if there are any,
    chi_square and p_value are None because the test is not defined.
    """
    observed = {int(b, 2): c for b, c in counts.items()}
    unexpected = sorted(k for k in observed if theory.get(k, 0.0) == 0.0)
    if unexpected:
        return {"chi_square": None, "dof": len(theory) - 1, "p_value": None,
                "unexpected_outcomes": unexpected}
    chi2 = sum((observed.get(k, 0) - shots * p) ** 2 / (shots * p) for k, p in theory.items())
    dof = len(theory) - 1
    from scipy.stats import chi2 as chi2_dist          # scipy comes with qiskit
    return {"chi_square": float(chi2), "dof": dof, "p_value": float(chi2_dist.sf(chi2, dof)),
            "unexpected_outcomes": []}
