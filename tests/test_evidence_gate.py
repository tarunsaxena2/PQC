"""Tests for src/evidence_gate.py. Synthetic but valid records (counts sampled from the exact theory) are written to a temp
folder; each test then breaks one thing and the gate must name it."""
import copy
import json
from pathlib import Path
from unittest import mock

import numpy as np
import pytest

from src import evidence, evidence_gate, q2_shor, q3_run, q4_metrics
from src import q3_cipher as cipher
from src.quantum_env import RUN_LABEL, derive_seed
from src.shor_core import theory_distribution

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = {"python": "3.12", "qiskit": "2.6.1", "qiskit_aer": "0.18.0"}
CLEAN = {"commit": "abc1234", "dirty": False}


def _run_dict(counts, shots, label):
    return {"counts": counts, "shots": shots, "seed": 1, "seed_simulator": 1, "seed_transpiler": 1, "run_time_seconds": 0.1,
            "seed_label": label, "backend": "AerSimulator", "label": RUN_LABEL, "versions": dict(VERSIONS)}


def _sample(theory, shots, width, label):
    rng = np.random.default_rng(derive_seed(label))
    keys = list(theory)
    draws = rng.multinomial(shots, np.array([theory[k] for k in keys]))
    return {format(k, f"0{width}b"): int(n) for k, n in zip(keys, draws) if n}


def _shor(experiment, n, a, t, root, shots=1024):
    label = f"{experiment}_{n}_{a}"
    counts = _sample(theory_distribution(a, n, t), shots, t, label)
    result = q2_shor._summarise(counts, shots, a, n, t)
    path = f"data/quantum_diagrams/{label}.txt"
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text("diagram", encoding="utf-8")
    with mock.patch.object(evidence, "code_version", return_value=dict(CLEAN)):
        rec = evidence.make_record(experiment, {"kind": "shor", "N": n, "a": a, "n_count": t}, _run_dict(counts, shots, label),
                                   {"qubits": 2 * n.bit_length() + 3}, result, path)
    return rec


def _grover(secret, iterations, root, shots=1024):
    label = f"q3_{secret}_{iterations}"
    inst = cipher.make_instance(secret)
    sols = inst["solutions"]
    counts = _sample(cipher.theory_distribution(sols, iterations), shots, 8, label)
    fake_circuit = mock.Mock()
    fake_circuit.depth.return_value = 1
    with mock.patch.object(q3_run, "run_circuit", return_value=_run_dict(counts, shots, label)), \
            mock.patch("src.gatelist.GateList.to_qiskit", return_value=fake_circuit), \
            mock.patch.object(evidence, "code_version", return_value=dict(CLEAN)):
        rec, _ = q3_run.run_q3(secret, iterations, shots)
    rec["circuit_diagram"] = f"data/quantum_diagrams/{label}.txt"
    (root / rec["circuit_diagram"]).parent.mkdir(parents=True, exist_ok=True)
    (root / rec["circuit_diagram"]).write_text("diagram", encoding="utf-8")
    return rec


def _metrics(n, n_mod):
    measured = {"n": n, "n_mod": n_mod, "a": 2, "seed": 9, "qubits": 2 * n + 3, "gates_before": 800, "ops_before": {"h": 1},
                "depth_after": 1000 + n, "size_after": 3000, "cx_after": 500 + n, "ops_after": {"cx": 500 + n}}
    with mock.patch.object(q4_metrics, "versions", return_value=dict(VERSIONS)), \
            mock.patch.object(q4_metrics, "code_version", return_value=dict(CLEAN)):
        return q4_metrics.make_record(measured)


def _world(root, with_q2_n21=False):
    best = cipher.optimal_iterations(1)
    runs = [_shor("q1_shor", 15, 7, 4, root), _shor("q1_shor", 21, 2, 8, root), _shor("q2_shor", 15, 7, 4, root),
            _shor("q2_shor", 15, 11, 4, root),                       # a different a with a different order: change the question
            _grover(0xA7, best, root), _grover(0x3C, best, root), _grover(0xA7, 3, root)]
    if with_q2_n21:
        runs.append(_shor("q2_shor", 21, 2, 6, root))
    return runs, [_metrics(4, 15), _metrics(5, 21), _metrics(6, 35)]


def _write(root, runs, metrics):
    (root / "runs.json").write_text(json.dumps({"schema_version": 1, "runs": runs}), encoding="utf-8")
    (root / "metrics.json").write_text(json.dumps({"schema_version": 1, "records": metrics}), encoding="utf-8")
    return root / "runs.json", root / "metrics.json"


def _gate(root, runs, metrics, builders=()):
    runs_path, metrics_path = _write(root, runs, metrics)
    return evidence_gate.check_gate(runs_path, metrics_path, root, builders=list(builders))


def _find(runs, experiment, **want):
    return next(r for r in runs if r["experiment"] == experiment and all(r["problem"].get(k) == v for k, v in want.items()))


def _has(outcome, text):
    return any(text in problem for problem in outcome["problems"])


# ----------------------------------------------------------------------------- a complete, honest set passes
def test_a_complete_honest_set_passes(tmp_path):
    runs, metrics = _world(tmp_path)
    outcome = _gate(tmp_path, runs, metrics)
    assert outcome["problems"] == [], outcome["problems"]
    assert any("q2_shor" in note and "21" in note for note in outcome["notes"])


def test_the_optional_q2_n21_run_is_checked_when_it_exists(tmp_path):
    runs, metrics = _world(tmp_path, with_q2_n21=True)
    outcome = _gate(tmp_path, runs, metrics)
    assert outcome["problems"] == [] and outcome["notes"] == []


def test_the_real_builders_pass_the_static_guard_inside_the_gate(tmp_path):
    runs, metrics = _world(tmp_path)
    builders = [str((ROOT / b).resolve()) for b in evidence_gate.BUILDERS]
    assert _gate(tmp_path, runs, metrics, builders)["problems"] == []


# ----------------------------------------------------------------------------- a run without a record fails
@pytest.mark.parametrize("experiment,want", [("q1_shor", {"N": 15}), ("q1_shor", {"N": 21}), ("q2_shor", {"N": 15})])
def test_a_missing_required_shor_record_fails(tmp_path, experiment, want):
    runs, metrics = _world(tmp_path)
    runs = [r for r in runs if not (r["experiment"] == experiment and all(r["problem"].get(k) == v for k, v in want.items()))]
    assert _has(_gate(tmp_path, runs, metrics), f"no record for the required run {experiment}")


def test_missing_grover_secrets_fail(tmp_path):
    runs, metrics = _world(tmp_path)
    runs = [r for r in runs if r["experiment"] != "q3_grover" or r["problem"]["instance_secret"] == 0xA7]
    assert _has(_gate(tmp_path, runs, metrics), "q3_grover needs records for 2 different secrets")


def test_missing_q4_metrics_fail(tmp_path):
    runs, metrics = _world(tmp_path)
    assert _has(_gate(tmp_path, runs, metrics[:2]), "no Q4 metrics record for n = 6")


def test_an_empty_evidence_file_fails_everything_required(tmp_path):
    outcome = _gate(tmp_path, [], [])
    assert len(outcome["problems"]) >= 7


def test_an_unreadable_evidence_file_fails(tmp_path):
    (tmp_path / "runs.json").write_text("not json", encoding="utf-8")
    assert _has(evidence_gate.check_gate(tmp_path / "runs.json", tmp_path / "m.json", tmp_path, builders=[]), "cannot read")


# ----------------------------------------------------------------------------- results must follow from the counts
def test_a_stored_success_that_does_not_follow_from_the_counts_fails(tmp_path):
    runs, metrics = _world(tmp_path)
    _find(runs, "q1_shor", N=15)["result"]["success_shots"] += 10
    assert _has(_gate(tmp_path, runs, metrics), "counts give")


def test_stored_factors_that_do_not_follow_from_the_counts_fail(tmp_path):
    runs, metrics = _world(tmp_path)
    rec = _find(runs, "q2_shor", N=15)
    rec["result"]["factors_found"] = [{"factors": [3, 5], "shots": 1}]
    assert _has(_gate(tmp_path, runs, metrics), "do not follow from the counts")


def test_edited_counts_are_caught_through_the_shots_check(tmp_path):
    runs, metrics = _world(tmp_path)
    rec = _find(runs, "q1_shor", N=21)
    key = next(iter(rec["counts"]))
    rec["counts"][key] += 1
    assert _has(_gate(tmp_path, runs, metrics), "counts do not add up to shots")


def test_grover_solutions_must_follow_from_the_pairs(tmp_path):
    runs, metrics = _world(tmp_path)
    _find(runs, "q3_grover", instance_secret=0xA7, iterations=cipher.optimal_iterations(1))["result"]["solutions"] = [1]
    assert _has(_gate(tmp_path, runs, metrics), "the pairs allow")


def test_grover_pairs_must_come_from_the_stated_secret(tmp_path):
    runs, metrics = _world(tmp_path)
    _find(runs, "q3_grover", instance_secret=0xA7, iterations=3)["problem"]["instance_secret"] = 0x11
    assert _has(_gate(tmp_path, runs, metrics), "not made by the stated secret key")


def test_grover_success_must_follow_from_the_counts(tmp_path):
    runs, metrics = _world(tmp_path)
    _find(runs, "q3_grover", instance_secret=0x3C, iterations=cipher.optimal_iterations(1))["result"]["success_shots"] = 5
    assert _has(_gate(tmp_path, runs, metrics), "counts give")


# ----------------------------------------------------------------------------- change the question
def test_shor_with_only_one_n_fails_change_the_question(tmp_path):
    runs, metrics = _world(tmp_path)
    runs = [r for r in runs if not (r["experiment"] == "q1_shor" and r["problem"]["N"] == 21)]
    assert _has(_gate(tmp_path, runs, metrics), "needs runs for two different N")


def test_q2_with_one_n_and_one_a_fails_change_the_question(tmp_path):
    runs, metrics = _world(tmp_path)
    runs = [r for r in runs if not (r["experiment"] == "q2_shor" and r["problem"]["a"] == 11)]
    assert _has(_gate(tmp_path, runs, metrics), "q2_shor: change-the-question needs runs for two different N (or two different a)")


def test_q2_with_two_values_of_a_that_give_the_same_outcomes_fails(tmp_path):
    runs, metrics = _world(tmp_path)
    runs = [r for r in runs if not (r["experiment"] == "q2_shor" and r["problem"]["a"] == 11)]
    runs.append(_shor("q2_shor", 15, 2, 4, tmp_path))                 # a = 2 has the same order (4) as a = 7
    assert _has(_gate(tmp_path, runs, metrics), "different a gave the same set of outcomes")


def test_two_different_n_with_the_same_factors_fail(tmp_path):
    runs, metrics = _world(tmp_path)
    rec = _find(runs, "q1_shor", N=21)
    rec["result"]["factors_found"] = copy.deepcopy(_find(runs, "q1_shor", N=15)["result"]["factors_found"])
    assert _has(_gate(tmp_path, runs, metrics), "different N gave the same factors")


def test_grover_with_one_secret_at_the_optimum_fails_change_the_question(tmp_path):
    runs, metrics = _world(tmp_path)
    runs = [r for r in runs if not (r["experiment"] == "q3_grover" and r["problem"]["instance_secret"] == 0x3C)]
    assert _has(_gate(tmp_path, runs, metrics), "change-the-question needs runs at the optimal iterations")


def test_a_grover_run_that_missed_the_secret_at_the_optimum_fails(tmp_path):
    runs, metrics = _world(tmp_path)
    _find(runs, "q3_grover", instance_secret=0xA7, iterations=cipher.optimal_iterations(1))["result"]["recovered_the_secret"] = False
    assert _has(_gate(tmp_path, runs, metrics), "the secret was not recovered")


# ----------------------------------------------------------------------------- traceability and fit
def test_a_record_made_on_uncommitted_code_fails(tmp_path):
    runs, metrics = _world(tmp_path)
    runs[0]["code"]["dirty"] = True
    assert _has(_gate(tmp_path, runs, metrics), "made on uncommitted code")


def test_unknown_code_state_also_fails(tmp_path):
    runs, metrics = _world(tmp_path)
    runs[1]["code"]["dirty"] = None
    assert _has(_gate(tmp_path, runs, metrics), "made on uncommitted code")


def test_a_metrics_record_on_uncommitted_code_fails(tmp_path):
    runs, metrics = _world(tmp_path)
    metrics[0]["code"]["dirty"] = True
    assert _has(_gate(tmp_path, runs, metrics), "made on uncommitted code")


def test_a_missing_diagram_file_fails(tmp_path):
    runs, metrics = _world(tmp_path)
    (tmp_path / runs[0]["circuit_diagram"]).unlink()
    assert _has(_gate(tmp_path, runs, metrics), "circuit diagram file")


def test_runs_of_different_questions_in_the_same_second_get_different_ids(tmp_path):
    runs, _ = _world(tmp_path)
    ids = [r["id"] for r in runs]
    assert len(ids) == len(set(ids))


def test_a_repeated_id_fails(tmp_path):
    runs, metrics = _world(tmp_path)
    runs.append(copy.deepcopy(runs[0]))
    assert _has(_gate(tmp_path, runs, metrics), "id is repeated")


def test_an_invalid_record_is_named(tmp_path):
    runs, metrics = _world(tmp_path)
    runs[0]["label"] = "real hardware"
    assert _has(_gate(tmp_path, runs, metrics), "label must be")


def test_a_distribution_rejected_by_its_theory_fails(tmp_path):
    runs, metrics = _world(tmp_path)
    _find(runs, "q1_shor", N=15)["result"]["chi_square_vs_theory"]["p_value"] = 1e-9
    assert _has(_gate(tmp_path, runs, metrics), "rejected by the theory")


def test_an_impossible_outcome_fails(tmp_path):
    runs, metrics = _world(tmp_path)
    _find(runs, "q2_shor", N=15)["result"]["chi_square_vs_theory"]["impossible_outcome_shots"] = 3
    assert _has(_gate(tmp_path, runs, metrics), "impossible")


# ----------------------------------------------------------------------------- metrics and the guard
def test_a_metrics_record_with_the_wrong_qubit_count_fails(tmp_path):
    runs, metrics = _world(tmp_path)
    metrics[1]["before"]["qubits"] = 14
    assert _has(_gate(tmp_path, runs, metrics), "qubits do not match 2n + 3")


def test_a_shortcut_in_a_builder_fails_the_gate(tmp_path):
    runs, metrics = _world(tmp_path)
    bad = tmp_path / "bad_builder.py"
    bad.write_text("period = classical_order(7, 15)\n", encoding="utf-8")
    assert _has(_gate(tmp_path, runs, metrics, [str(bad)]), "classical_order")


def test_the_command_line_exit_code_follows_the_result(capsys):
    with mock.patch.object(evidence_gate, "check_gate", return_value={"problems": [], "notes": [], "runs": 1, "metrics": 3}):
        assert evidence_gate.main([]) == 0
    with mock.patch.object(evidence_gate, "check_gate", return_value={"problems": ["something is wrong"], "notes": [], "runs": 0, "metrics": 0}):
        assert evidence_gate.main([]) == 1
    assert "FAIL: something is wrong" in capsys.readouterr().out
