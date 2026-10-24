"""Tests for src/shor_core.py: post-processing, exact theory (cross-checked), chi-square, N = 15 reference patterns."""
import math

import pytest

from src.shor_core import (COPRIME_A, N15, PATTERNS, UNITS, apply_pattern, chi_square_pooled, classical_order,
                           factors_from_bitstring, factors_from_period, multiplier_for, theory_distribution,
                           theory_success_rate)


# ----------------------------------------------------------------------------- N = 15 reference patterns
@pytest.mark.parametrize("m", UNITS)
def test_every_pattern_multiplies_mod_15_on_the_reachable_states(m):
    for x in range(1, N15):                                # 1..14: the only states Shor's circuit reaches
        assert apply_pattern(PATTERNS[m], x) == (m * x) % N15


@pytest.mark.parametrize("m", UNITS)
def test_every_pattern_is_a_permutation_of_0_to_15(m):
    assert sorted(apply_pattern(PATTERNS[m], x) for x in range(16)) == list(range(16))


@pytest.mark.parametrize("m", UNITS)
def test_states_0_and_15_are_swapped_only_by_the_x_gate_patterns(m):
    uses_x = any(op[0] == "x" for op in PATTERNS[m])
    assert apply_pattern(PATTERNS[m], 0) == (15 if uses_x else 0)
    assert apply_pattern(PATTERNS[m], 15) == (0 if uses_x else 15)


def test_patterns_cover_exactly_the_numbers_coprime_to_15():
    assert set(PATTERNS) == set(UNITS) == {m for m in range(1, 15) if all(m % p for p in (3, 5))}


def test_multiplier_is_a_to_the_power_mod_15():
    assert multiplier_for(7, 1) == 7 and multiplier_for(7, 2) == 4 and multiplier_for(7, 4) == 1


def test_a_sharing_a_factor_is_rejected():
    for a in (3, 5, 6, 9, 10, 12):
        with pytest.raises(ValueError):
            multiplier_for(a, 1)


# ----------------------------------------------------------------------------- post-processing
def test_classical_order():
    assert classical_order(7, 15) == 4 and classical_order(2, 15) == 4 and classical_order(4, 15) == 2
    assert classical_order(2, 21) == 6 and classical_order(2, 35) == 12


def test_factors_from_period():
    assert factors_from_period(4, 7, 15) == (3, 5)
    assert factors_from_period(6, 2, 21) == (3, 7)
    assert factors_from_period(1, 7, 15) is None and factors_from_period(3, 7, 15) is None
    assert factors_from_period(2, 7, 15) is None and factors_from_period(0, 7, 15) is None


def test_factors_from_bitstring():
    assert factors_from_bitstring("0100", 7, 15) == (3, 5) and factors_from_bitstring("1100", 7, 15) == (3, 5)
    assert factors_from_bitstring("0000", 7, 15) is None and factors_from_bitstring("1000", 7, 15) is None
    assert factors_from_bitstring("0100", 7) == (3, 5)            # n defaults to 15


# ----------------------------------------------------------------------------- theory
def test_theory_for_a7_n15_is_four_equal_peaks():
    theory = theory_distribution(7, 15, 4)
    for y in (0, 4, 8, 12):
        assert theory[y] == pytest.approx(0.25, abs=1e-12)
    assert sum(p for y, p in theory.items() if y not in (0, 4, 8, 12)) < 1e-12
    assert theory_success_rate(7, 15, 4) == pytest.approx(0.5)


@pytest.mark.parametrize("a,n,t", [(7, 15, 4), (2, 15, 4), (4, 15, 4), (2, 21, 8), (4, 21, 8), (5, 21, 8), (2, 35, 10)])
def test_theory_is_a_probability_distribution(a, n, t):
    theory = theory_distribution(a, n, t)
    assert len(theory) == 2 ** t and abs(sum(theory.values()) - 1.0) < 1e-9 and min(theory.values()) >= 0


@pytest.mark.parametrize("a,n,t", [(7, 15, 4), (2, 21, 6), (2, 21, 8), (5, 21, 7), (11, 35, 8)])
def test_theory_agrees_with_an_independent_exact_calculation(a, n, t):
    """Second method: the exact state after the controlled-U powers is (1/sqrt M) sum_x |x>|a^x mod n>, so
    P(y) = sum over work values w of | (1/M) sum_{x: a^x = w} exp(-2 pi i x y / M) |^2."""
    size = 2 ** t
    by_work = {}
    for x in range(size):
        by_work.setdefault(pow(a, x, n), []).append(x)
    theory = theory_distribution(a, n, t)
    for y in range(size):
        exact = 0.0
        for xs in by_work.values():
            amplitude = sum(complex(math.cos(-2 * math.pi * x * y / size), math.sin(-2 * math.pi * x * y / size))
                            for x in xs) / size
            exact += abs(amplitude) ** 2
        assert theory[y] == pytest.approx(exact, abs=1e-9)


def test_theory_success_rate_is_a_probability_and_changes_with_n():
    s15, s21 = theory_success_rate(7, 15, 4), theory_success_rate(2, 21, 8)
    assert 0 < s15 < 1 and 0 < s21 < 1 and s15 != s21


# ----------------------------------------------------------------------------- chi-square
def _bits(y, t):
    return format(y, f"0{t}b")


def test_chi_square_perfect_fit_is_zero():
    theory = theory_distribution(7, 15, 4)
    counts = {_bits(y, 4): 250 for y in (0, 4, 8, 12)}
    out = chi_square_pooled(counts, theory, 1000)
    assert out["chi_square"] == pytest.approx(0.0, abs=1e-9) and out["dof"] == 3 and out["cells"] == 4
    assert out["p_value"] == pytest.approx(1.0) and out["impossible_outcome_shots"] == 0


def test_chi_square_known_value():
    counts = {"0000": 300, "0100": 200, "1000": 250, "1100": 250}
    out = chi_square_pooled(counts, theory_distribution(7, 15, 4), 1000)
    assert out["chi_square"] == pytest.approx(20.0, abs=1e-6) and out["p_value"] < 0.001


def test_chi_square_reports_impossible_outcomes():
    out = chi_square_pooled({"0001": 10, "0000": 90}, theory_distribution(7, 15, 4), 100)
    assert out["chi_square"] is None and out["p_value"] == 0.0 and out["impossible_outcome_shots"] == 10


def test_chi_square_pools_small_cells_for_n21():
    theory = theory_distribution(2, 21, 8)
    shots = 10000
    counts = {_bits(y, 8): round(shots * p) for y, p in theory.items() if round(shots * p) > 0}
    out = chi_square_pooled(counts, theory, shots)
    assert out["cells"] < 256 and out["dof"] == out["cells"] - 1
    assert out["chi_square"] < 10 and out["p_value"] > 0.5
