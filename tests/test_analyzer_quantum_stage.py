"""Tests for stego_analyzer/quantum_stage.py. Shor is run through a fake that samples the exact theory, so the stage's own logic
(bases, factors from the counts, private key, plaintext, states, evidence) is tested without Qiskit."""
from pathlib import Path
from unittest import mock

import numpy as np
import pytest

from src import evidence, q2_shor
from src.evidence import load_runs, validate_record
from src.quantum_env import RUN_LABEL, derive_seed
from src.shor_core import theory_distribution
from src.static_guard import scan_files
from stego_analyzer import quantum_stage as qs

ROOT = Path(__file__).resolve().parents[1]
CLEAN = {"commit": "abc1234", "dirty": False}


def _fake_run_q2(fail_bases=(), calls=None):
    def fake(n, a=None, shots=None, n_count=None, now=None, context=None):
        if calls is not None:
            calls.append(a)
        try:
            pow(a, -1, n)
        except ValueError:
            raise ValueError(f"a={a} is not invertible mod {n}; the factors are already known") from None
        t, shots = q2_shor.DEFAULT_N_COUNT[n], shots or q2_shor.DEFAULT_SHOTS[n]
        label = f"fake_{n}_{a}"
        if a in fail_bases:
            counts = {format(0, f"0{t}b"): shots}
        else:
            theory = theory_distribution(a, n, t)
            rng = np.random.default_rng(derive_seed(label))
            keys = list(theory)
            draws = rng.multinomial(shots, np.array([theory[k] for k in keys]))
            counts = {format(k, f"0{t}b"): int(c) for k, c in zip(keys, draws) if c}
        result = q2_shor._summarise(counts, shots, a, n, t)
        run = {"counts": counts, "shots": shots, "seed": 1, "seed_simulator": 1, "seed_transpiler": 1, "run_time_seconds": 0.1,
               "seed_label": label, "backend": "AerSimulator", "label": RUN_LABEL,
               "versions": {"python": "3.12", "qiskit": "2.6.1", "qiskit_aer": "0.18.0"}}
        problem = {"kind": "shor_iterative", "N": n, "a": a, "n_count": t, **({"context": context} if context else {})}
        with mock.patch.object(evidence, "code_version", return_value=dict(CLEAN)):
            record = evidence.make_record("q2_shor", problem, run, {"qubits": 2 * n.bit_length() + 3}, result,
                                          f"data/quantum_diagrams/{label}.txt")
        return record, "description of the circuit"
    return fake


def _attack(n, e, c, fail_bases=(), calls=None, **kwargs):
    with mock.patch.object(q2_shor, "run_q2", side_effect=_fake_run_q2(fail_bases, calls)):
        return qs.attack_toy_rsa(n, e, c, **kwargs)


# ----------------------------------------------------------------------------- the attack
def test_a_toy_instance_is_broken_from_the_measured_counts_n15():
    out = _attack(15, 3, pow(2, 3, 15))
    assert out["state"] == qs.BROKEN and out["label"] == "Aer simulator, toy size"
    assert out["factors"] == [3, 5] and out["private_exponent"] == 3 and out["plaintext"] == 2
    assert out["attempts"][0]["a"] == 2 and len(out["evidence_ids"]) == 1


def test_a_toy_instance_is_broken_from_the_measured_counts_n21():
    out = _attack(21, 5, pow(4, 5, 21))
    assert out["state"] == qs.BROKEN and out["factors"] == [3, 7] and out["private_exponent"] == 5 and out["plaintext"] == 4


def test_change_the_question_changes_the_answer_with_no_code_change():
    a, b = _attack(15, 3, pow(2, 3, 15)), _attack(21, 5, pow(4, 5, 21))
    assert a["factors"] != b["factors"] and a["plaintext"] != b["plaintext"] and a["n"] != b["n"]


@pytest.mark.parametrize("n,exponents", [(15, (3, 5, 7)), (21, (5, 7, 11)), (35, (5, 7, 11))])
def test_every_message_is_recovered_for_several_public_exponents(n, exponents):
    for e in exponents:
        for m in range(n):
            out = _attack(n, e, pow(m, e, n))
            assert out["state"] == qs.BROKEN and out["plaintext"] == m, (n, e, m)


def test_no_factors_from_shor_means_no_factors_even_though_n_is_easy():
    """The stage must not factor n itself: when Shor gives nothing, it returns nothing."""
    out = _attack(15, 3, 8, fail_bases=range(2, 15))
    assert out["state"] == qs.NO_FACTORS and out["factors"] is None and out["plaintext"] is None and out["private_exponent"] is None
    assert len(out["attempts"]) == 3 and all(not a["factors_found"] for a in out["attempts"])


def test_a_base_that_is_not_invertible_is_skipped_and_not_counted():
    calls = []
    out = _attack(15, 3, 8, fail_bases={2}, calls=calls)
    assert calls[:3] == [2, 3, 4] and [a["a"] for a in out["attempts"]] == [2, 4]
    assert out["state"] == qs.BROKEN and out["factors"] == [3, 5]


def test_at_most_max_bases_runs_are_made():
    out = _attack(15, 3, 8, fail_bases=range(2, 15), max_bases=2)
    assert len(out["attempts"]) == 2 and out["state"] == qs.NO_FACTORS


def test_factors_without_a_usable_key_give_factored_only():
    out = _attack(15, 2, pow(2, 2, 15))                           # e = 2 is not invertible mod (3-1)(5-1) = 8
    assert out["state"] == qs.FACTORED_ONLY and out["factors"] == [3, 5] and out["plaintext"] is None and "invertible" in out["note"]


# ----------------------------------------------------------------------------- a measured result that cannot be trusted is not used
def _forced_factors(factors):
    """A fake Shor run that claims the given factors, whatever the circuit would have measured."""
    inner = _fake_run_q2()

    def fake(n, a=None, shots=None, n_count=None, now=None, context=None):
        record, description = inner(n, a, shots, n_count, now, context)
        record["result"]["factors_found"] = [{"factors": list(factors), "shots": 100}]
        return record, description
    return fake


def test_factors_that_do_not_multiply_to_n_are_not_used():
    with mock.patch.object(q2_shor, "run_q2", side_effect=_forced_factors((2, 5))):
        out = qs.attack_toy_rsa(15, 3, 8)
    assert out["state"] == qs.NO_FACTORS and out["factors"] is None and out["plaintext"] is None and len(out["attempts"]) == 3


def test_a_recovered_message_that_does_not_re_encrypt_to_the_ciphertext_is_not_reported_as_broken():
    """Claimed factors 2 and 8 multiply to 16 but are not primes: the key they give does not decrypt, and the stage must notice."""
    with mock.patch.object(q2_shor, "run_q2", side_effect=_forced_factors((2, 8))), \
            mock.patch.dict(q2_shor.DEFAULT_N_COUNT, {16: 4}), mock.patch.dict(q2_shor.DEFAULT_SHOTS, {16: 64}), \
            mock.patch.dict(q2_shor.DEFAULT_A, {16: 3}):
        out = qs.attack_toy_rsa(16, 3, 2)
    assert out["state"] == qs.FACTORED_ONLY and out["plaintext"] is None and "re-encrypt" in out["note"]


# ----------------------------------------------------------------------------- sizes and inputs
@pytest.mark.parametrize("n", [36, 77, 221, 3233])
def test_a_big_modulus_is_not_attacked_and_nothing_is_run(n):
    with mock.patch.object(q2_shor, "run_q2") as run:
        out = qs.attack_toy_rsa(n, 3, 5)
    assert out["state"] == qs.NOT_TOY and "estimate" in out["note"] and out["factors"] is None
    run.assert_not_called()


def test_the_toy_limit_matches_the_q2_limit():
    assert qs.MAX_TOY_N == q2_shor.MAX_TOY_N == 35 and qs.is_toy(35) and not qs.is_toy(36) and not qs.is_toy(3)


@pytest.mark.parametrize("args", [(15, 3, 15), (15, 3, -1), (15, 1, 2), (3, 3, 1), (True, 3, 1), ("15", 3, 1), (15.0, 3, 1)])
def test_bad_inputs_are_invalid_and_nothing_is_run(args):
    with mock.patch.object(q2_shor, "run_q2") as run:
        out = qs.attack_toy_rsa(*args)
    assert out["state"] == qs.INVALID
    run.assert_not_called()


# ----------------------------------------------------------------------------- evidence
def test_every_run_is_saved_as_a_valid_record_with_the_analyzer_context(tmp_path):
    runs = tmp_path / "runs.json"
    out = _attack(15, 3, 8, fail_bases={2}, save_to=runs, root=tmp_path)
    records = load_runs(runs)
    assert [r["id"] for r in records] == out["evidence_ids"] and len(records) == 2
    assert all(validate_record(r) == [] and r["problem"]["context"] == "stego_analyzer" for r in records)
    assert all((tmp_path / r["circuit_diagram"]).is_file() for r in records)


def test_nothing_is_saved_when_no_path_is_given(tmp_path):
    out = _attack(15, 3, 8)
    assert out["state"] == qs.BROKEN and list(tmp_path.iterdir()) == []


# ----------------------------------------------------------------------------- rule 8
def test_the_stage_passes_the_static_guard():
    assert scan_files([ROOT / "stego_analyzer/quantum_stage.py"]) == []


def test_the_stage_does_not_import_the_classical_post_processing():
    source = (ROOT / "stego_analyzer/quantum_stage.py").read_text(encoding="utf-8")
    assert "shor_core" not in source.replace("classical post-processing", "") and "gcd" not in source.replace("no gcd", "")


def test_the_static_guard_would_catch_a_classical_factoring_step_in_the_stage():
    from src.static_guard import scan_source
    source = (ROOT / "stego_analyzer/quantum_stage.py").read_text(encoding="utf-8")
    assert scan_source(source + "\nfactors = factorint(n)\n") != [] and scan_source(source + "\nfrom math import gcd\n") != []
