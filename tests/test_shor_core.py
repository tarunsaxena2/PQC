"""Tests for src/shor_core.py: gate patterns checked against plain arithmetic, post-processing, theory."""
import pytest

from src.shor_core import (COPRIME_A, N15, PATTERNS, UNITS, apply_pattern, chi_square_vs_theory,
                           classical_order, factors_from_bitstring, factors_from_period, multiplier_for,
                           theory_distribution, theory_success_rate)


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
    assert multiplier_for(7, 8) == 1


def test_a_sharing_a_factor_is_rejected():
    for a in (3, 5, 6, 9, 10, 12):
        with pytest.raises(ValueError):
            multiplier_for(a, 1)


def test_classical_order():
    assert classical_order(7) == 4 and classical_order(2) == 4 and classical_order(4) == 2
    assert classical_order(14) == 2


def test_factors_from_period():
    assert factors_from_period(4, 7) == (3, 5)
    assert factors_from_period(1, 7) is None and factors_from_period(3, 7) is None
    assert factors_from_period(2, 7) is None and factors_from_period(0, 7) is None


def test_factors_from_bitstring_for_a7():
    assert factors_from_bitstring("0100", 7) == (3, 5) and factors_from_bitstring("1100", 7) == (3, 5)
    assert factors_from_bitstring("0000", 7) is None and factors_from_bitstring("1000", 7) is None


def test_theory_for_a7_is_four_equal_peaks():
    assert theory_distribution(7) == {0: 0.25, 4: 0.25, 8: 0.25, 12: 0.25}
    assert theory_success_rate(7) == 0.5


@pytest.mark.parametrize("a", COPRIME_A)
def test_theory_is_a_probability_distribution(a):
    theory = theory_distribution(a)
    assert theory is not None and abs(sum(theory.values()) - 1.0) < 1e-12


def test_theory_is_none_when_period_does_not_divide_counting_register():
    assert theory_distribution(2, n_count=3, n=21) is None      # order of 2 mod 21 is 6; 6 does not divide 8


def test_chi_square_perfect_fit_is_zero():
    out = chi_square_vs_theory({"0000": 250, "0100": 250, "1000": 250, "1100": 250}, theory_distribution(7), 1000)
    assert out["chi_square"] == 0.0 and out["dof"] == 3 and out["p_value"] == pytest.approx(1.0)


def test_chi_square_known_value():
    counts = {"0000": 300, "0100": 200, "1000": 250, "1100": 250}
    out = chi_square_vs_theory(counts, theory_distribution(7), 1000)
    assert out["chi_square"] == pytest.approx(20.0)             # (50^2 + 50^2) / 250 * 2 = 20
    assert out["p_value"] < 0.001


def test_chi_square_reports_outcomes_outside_theory():
    out = chi_square_vs_theory({"0001": 10, "0000": 90}, theory_distribution(7), 100)
    assert out["unexpected_outcomes"] == [1] and out["chi_square"] is None and out["p_value"] is None
