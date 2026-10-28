"""fit_tests.py - does the measured distribution match the theory? (plan v3 rule 5)

chi_square_binned() merges cells with a small expected count into bins of at least `min_expected` shots, then:
    3 or more bins   Pearson chi-square test
    2 bins           exact binomial test (chi-square is unreliable when one bin expects only a fraction of a shot)
    1 bin            nothing to test: p_value is None
Cells that the theory calls impossible (expected < 1e-9 shots) are not binned: if one was measured, the result says so
(chi_square None, p_value 0.0, impossible_outcome_shots > 0).
A correct circuit gives a p-value below 0.001 about once in a thousand runs.
"""
from __future__ import annotations

IMPOSSIBLE = 1e-9


def chi_square_binned(counts: dict, theory: dict, shots: int, min_expected: float = 5.0) -> dict:
    """counts: {bitstring: count}; theory: {outcome integer: probability}."""
    from scipy.stats import binomtest, chi2

    observed = {int(b, 2): c for b, c in counts.items()}
    impossible = sum(observed.get(y, 0) for y, p in theory.items() if shots * p < IMPOSSIBLE)
    if impossible:
        return {"chi_square": None, "dof": None, "p_value": 0.0, "cells": None, "test": "impossible outcome",
                "impossible_outcome_shots": impossible}

    # sort by the expected count only (never by what was observed: that would bias the test)
    order = sorted((y for y, p in theory.items() if shots * p >= IMPOSSIBLE), key=lambda y: (theory[y], y))
    bins, current_e, current_o, leftover = [], 0.0, 0, None
    for y in order:
        expected, seen = shots * theory[y], observed.get(y, 0)
        if expected >= min_expected:
            if current_e > 0:                                     # small cells that never reached min_expected
                leftover, current_e, current_o = (current_e, current_o), 0.0, 0
            bins.append((expected, seen))
            continue
        current_e += expected
        current_o += seen
        if current_e >= min_expected:
            bins.append((current_e, current_o))
            current_e, current_o = 0.0, 0
    if current_e > 0:
        leftover = (current_e, current_o)
    if leftover:
        if len(bins) == 1 or not bins:
            bins.append(leftover)                                 # a small remainder: tested exactly below
        else:
            smallest = min(range(len(bins)), key=lambda i: bins[i][0])
            bins[smallest] = (bins[smallest][0] + leftover[0], bins[smallest][1] + leftover[1])

    if len(bins) <= 1:
        return {"chi_square": None, "dof": 0, "p_value": None, "cells": len(bins), "test": None, "impossible_outcome_shots": 0}
    if len(bins) == 2:
        expected, seen = bins[0]
        return {"chi_square": None, "dof": 1, "p_value": float(binomtest(seen, shots, expected / shots).pvalue), "cells": 2,
                "test": "exact binomial", "impossible_outcome_shots": 0}
    statistic = sum((seen - expected) ** 2 / expected for expected, seen in bins)
    dof = len(bins) - 1
    return {"chi_square": float(statistic), "dof": dof, "p_value": float(chi2.sf(statistic, dof)), "cells": len(bins),
            "test": "chi-square", "impossible_outcome_shots": 0}
