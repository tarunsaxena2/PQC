"""Tests for src/fit_tests.py: the binned chi-square / exact binomial test, including a calibration against known data."""
import numpy as np
import pytest

from src.fit_tests import chi_square_binned
from src.q3_cipher import make_instance, theory_distribution as grover_theory
from src.shor_core import theory_distribution as shor_theory


def _bits(y, width):
    return format(y, f"0{width}b")


def _sample(theory, shots, width, rng):
    keys = list(theory)
    p = np.array([theory[k] for k in keys])
    draws = rng.multinomial(shots, p / p.sum())
    return {_bits(k, width): int(n) for k, n in zip(keys, draws) if n}


def test_a_perfect_fit_has_chi_square_zero():
    theory = shor_theory(7, 15, 4)
    out = chi_square_binned({_bits(y, 4): 250 for y in (0, 4, 8, 12)}, theory, 1000)
    assert out["chi_square"] == pytest.approx(0.0, abs=1e-9) and out["test"] == "chi-square" and out["cells"] == 4


def test_known_chi_square_value():
    out = chi_square_binned({"0000": 300, "0100": 200, "1000": 250, "1100": 250}, shor_theory(7, 15, 4), 1000)
    assert out["chi_square"] == pytest.approx(20.0, abs=1e-6) and out["p_value"] < 0.001 and out["dof"] == 3


def test_an_impossible_outcome_is_reported():
    out = chi_square_binned({"0001": 5, "0100": 1019}, shor_theory(7, 15, 4), 1024)
    assert out["test"] == "impossible outcome" and out["p_value"] == 0.0 and out["impossible_outcome_shots"] == 5


def test_two_bins_use_the_exact_binomial_test():
    solutions = make_instance(0xA7)["solutions"]
    theory = grover_theory(solutions, 12)                        # success 0.99995: the rest expects 0.05 shots
    ok = chi_square_binned({"10100111": 1024}, theory, 1024)
    one_miss = chi_square_binned({"10100111": 1023, "00000000": 1}, theory, 1024)
    many_misses = chi_square_binned({"10100111": 984, "00000000": 40}, theory, 1024)
    assert ok["test"] == "exact binomial" and ok["p_value"] > 0.9
    assert one_miss["p_value"] > 0.001                           # one miss is plausible; a chi-square would reject it
    assert many_misses["p_value"] < 1e-20


def test_one_bin_means_nothing_to_test():
    out = chi_square_binned({"0": 100}, {0: 1.0}, 100)
    assert out["p_value"] is None and out["test"] is None


def test_cells_are_binned_without_looking_at_the_observed_counts():
    """Regression: sorting cells by (expected, observed) paired low counts together and rejected correct data every time."""
    rng = np.random.default_rng(11)
    theory = grover_theory(make_instance(0xA7)["solutions"], 0)         # 256 cells with 4 expected shots each
    rejected = sum(chi_square_binned(_sample(theory, 1024, 8, rng), theory, 1024)["p_value"] < 0.05 for _ in range(300))
    assert rejected / 300 < 0.12                                         # about 5 percent; the bug gave 100 percent


@pytest.mark.parametrize("label,theory,width", [("Shor N=21", shor_theory(2, 21, 8), 8), ("Grover k=3", grover_theory(make_instance(0xA7)["solutions"], 3), 8)])
def test_data_drawn_from_the_theory_is_rarely_rejected(label, theory, width):
    rng = np.random.default_rng(5)
    ps = [chi_square_binned(_sample(theory, 1024, width, rng), theory, 1024)["p_value"] for _ in range(400)]
    assert np.mean([p < 0.05 for p in ps]) < 0.10 and np.mean([p < 0.001 for p in ps]) < 0.01


def test_data_from_another_distribution_is_rejected():
    rng = np.random.default_rng(3)
    theory = grover_theory(make_instance(0xA7)["solutions"], 12)
    counts = {_bits(k, 8): int(n) for k, n in zip(range(256), rng.multinomial(1024, [1 / 256] * 256)) if n}
    assert chi_square_binned(counts, theory, 1024)["p_value"] < 1e-6
