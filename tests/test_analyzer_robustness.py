"""Break-the-analyzer tests for the quantum side of the Stego Analyzer (Week 4, Day 4, Tarun's part).

What is tested: awkward but legal inputs to the Shor stage and the estimate branch, and what the stage returns when the
modulus is not a real RSA modulus. The rule: never crash, never invent a break, always say what happened.
Corrupted, clean and other-tool IMAGES belong to the detector, extractor and cipher identifier; test those where they live.
Fast tests use the same Shor fake as test_analyzer_quantum_stage.py; the two slow tests use real Aer runs
(python -m pytest -m slow -q tests/test_analyzer_robustness.py).
"""
import pytest

from stego_analyzer import estimate as est
from stego_analyzer import quantum_stage as qs
from tests.test_analyzer_quantum_stage import _attack


# ----------------------------------------------------------------------------- edge messages and exponents (fast)
@pytest.mark.parametrize("n, e, m", [(21, 5, 0), (21, 5, 1), (21, 5, 20), (15, 7, 14), (35, 5, 1)])
def test_edge_messages_zero_one_and_n_minus_one_are_recovered(n, e, m):
    out = _attack(n, e, pow(m, e, n))
    assert out["state"] == qs.BROKEN and out["plaintext"] == m


def test_a_public_exponent_that_is_not_invertible_gives_factored_only_not_a_break():
    out = _attack(15, 2, pow(4, 2, 15))                  # gcd(2, phi(15) = 8) is not 1
    assert out["state"] == qs.FACTORED_ONLY and out["plaintext"] is None and out["private_exponent"] is None


def test_every_result_carries_the_label_and_matching_evidence_ids():
    for n, e, c in [(15, 3, 8), (21, 5, 2), (21, 3, 1), (15, 2, 1)]:
        out = _attack(n, e, c)
        assert out["label"] == "Aer simulator, toy size"
        assert len(out["evidence_ids"]) == len(out["attempts"])


def test_the_same_input_twice_gives_the_same_answer():
    first, second = _attack(21, 5, pow(4, 5, 21)), _attack(21, 5, pow(4, 5, 21))
    assert (first["state"], first["factors"], first["plaintext"]) == (second["state"], second["factors"], second["plaintext"])


def test_a_failed_shor_run_never_falls_back_to_classical_factoring():
    out = _attack(15, 3, 8, fail_bases=range(2, 15))
    assert out["state"] == qs.NO_FACTORS and out["factors"] is None and out["plaintext"] is None


@pytest.mark.parametrize("bad", [(15, 3, 15), (15, 3, -1), (15, 0, 1), (15, -3, 1), (0, 3, 0), (-15, 3, 1), (None, 3, 1),
                                 (15, 3, None), (15, 3, 2.0), ([15], 3, 1)])
def test_odd_types_and_ranges_are_invalid_and_never_raise(bad):
    try:
        out = qs.attack_toy_rsa(*bad)
    except TypeError:
        pytest.fail(f"attack_toy_rsa{bad} raised instead of returning invalid_input")
    assert out["state"] == qs.INVALID


@pytest.mark.parametrize("n", [36, 77, 221, 2 ** 64, 2 ** 2048 + 1])
def test_anything_above_the_toy_limit_runs_nothing_even_when_huge(n):
    out = qs.attack_toy_rsa(n, 65537, 2)
    assert out["state"] == qs.NOT_TOY and out["evidence_ids"] == []


# ----------------------------------------------------------------------------- the estimate branch (fast)
def test_the_first_size_above_the_toy_limit_is_estimated_and_the_limit_itself_is_not():
    assert est.estimate_for_modulus(qs.MAX_TOY_N)["state"] == "toy_use_shor_stage"
    assert est.estimate_for_modulus(qs.MAX_TOY_N + 1)["state"] == "vulnerable_estimate"


@pytest.mark.parametrize("n", [2 ** 512, 2 ** 1024, 2 ** 2048, 2 ** 4096])
def test_big_moduli_are_estimated_with_a_label_and_no_time(n):
    out = est.estimate_for_modulus(n)
    text = str(out).lower()
    assert out["state"] == "vulnerable_estimate" and "estimate" in out["label"].lower()
    assert "years to break" not in text and "hours to break" not in text


@pytest.mark.parametrize("n", [0, 1, 3, -5])
def test_too_small_moduli_are_rejected_by_the_estimate_branch(n):
    with pytest.raises(ValueError):
        est.estimate_for_modulus(n)


def test_a_missing_or_empty_metrics_file_gives_no_toy_measurements(tmp_path):
    (tmp_path / "empty.json").write_text('{"records": []}')
    for path in (tmp_path / "missing.json", tmp_path / "empty.json"):
        assert est.estimate_for_modulus(2 ** 1024, path)["toy_measurements"] == []


def test_a_file_that_is_not_a_metrics_file_is_refused_loudly_not_ignored(tmp_path):
    (tmp_path / "bad.json").write_text("{}")
    with pytest.raises(ValueError):
        est.estimate_for_modulus(2 ** 1024, tmp_path / "bad.json")


# ----------------------------------------------------------------------------- real Aer runs on bad moduli (slow)
@pytest.mark.slow
@pytest.mark.parametrize("n", [17, 25])
def test_a_prime_or_a_prime_square_is_never_reported_as_broken(n):
    pytest.importorskip("qiskit_aer")
    out = qs.attack_toy_rsa(n, 3, 2, shots=64, max_bases=1)
    assert out["state"] != qs.BROKEN and out["plaintext"] is None
