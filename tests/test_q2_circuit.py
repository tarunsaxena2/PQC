"""Tests for src/q2_circuit.py and src/q2_shor.py: the iterative circuit is checked against the exact theory (numpy, no Qiskit)."""
import math
from unittest import mock

import numpy as np
import pytest

from src import q2_shor
from src.evidence import validate_record
from src.q2_circuit import iterative_layout, shor_iterative_circuit
from src.shor_core import theory_distribution


def _max_error(a, n_mod, t):
    want, got = theory_distribution(a, n_mod, t), q2_shor.exact_distribution(a, n_mod, t)
    return max(abs(got.get(y, 0.0) - want[y]) for y in want)


# ----------------------------------------------------------------------------- the circuit
@pytest.mark.parametrize("n_mod", [15, 21, 35])
def test_the_register_count_is_2n_plus_3(n_mod):
    assert iterative_layout(n_mod, 4).total == 2 * n_mod.bit_length() + 3


def test_the_circuit_is_dynamic_with_one_measurement_per_round_and_a_reset_between_rounds():
    gl, layout, rounds = shor_iterative_circuit(7, 15, 4)
    counts = gl.count_ops()
    assert gl.is_dynamic and gl.n == 11 and gl.n_clbits == 4
    assert counts["measure"] == 4 and counts["reset"] == 3 and counts["cphase_if"] == 0 + 1 + 2 + 3
    assert [r["exponent"] for r in rounds] == [3, 2, 1, 0]


def test_a_multiplier_of_one_adds_no_arithmetic():
    _, _, rounds = shor_iterative_circuit(7, 15, 4)               # 7^8 = 7^4 = 1 mod 15 for the first two rounds
    assert [r["multiplier"] for r in rounds] == [1, 1, 4, 7]
    assert rounds[0]["gates"] < 10 and rounds[3]["gates"] > 500


@pytest.mark.parametrize("a,n_mod,t", [(7, 15, 4), (2, 15, 4), (11, 15, 3), (13, 15, 5), (4, 15, 3)])
def test_exact_distribution_equals_the_theory_n15(a, n_mod, t):
    assert _max_error(a, n_mod, t) < 1e-10


@pytest.mark.slow
@pytest.mark.parametrize("a,n_mod,t", [(2, 21, 6), (5, 21, 6)])
def test_exact_distribution_equals_the_theory_n21(a, n_mod, t):
    assert _max_error(a, n_mod, t) < 1e-10


def test_the_distribution_adds_up_to_one():
    assert sum(q2_shor.exact_distribution(7, 15, 4).values()) == pytest.approx(1.0)


def test_an_a_with_a_common_factor_is_rejected():
    for a in (3, 5, 6, 10):
        with pytest.raises(ValueError):
            shor_iterative_circuit(a, 15, 4)
    with pytest.raises(ValueError):
        shor_iterative_circuit(1, 15, 4)


def test_the_description_names_the_register_count_and_every_round():
    from src.q2_circuit import describe_circuit
    gl, layout, rounds = shor_iterative_circuit(7, 15, 4)
    text = describe_circuit(gl, layout, 7, rounds)
    assert "qubits 11 = 2n + 3" in text and text.count("round ") >= 4 and "measure q0 -> c3" in text


# ----------------------------------------------------------------------------- the runner, with a fake simulator
def _fake_run(circuit, shots, label, memory=False, master_seed=1):
    from src.quantum_env import RUN_LABEL, derive_seed
    dist = q2_shor.exact_distribution(7, 15, 4)
    rng = np.random.default_rng(derive_seed(label))
    keys = list(dist)
    draws = rng.multinomial(shots, np.array([dist[k] for k in keys]))
    return {"counts": {format(k, "04b"): int(n) for k, n in zip(keys, draws) if n}, "shots": shots, "seed": 7, "seed_simulator": 7,
            "seed_transpiler": 7, "run_time_seconds": 0.1, "seed_label": label, "backend": "AerSimulator", "label": RUN_LABEL,
            "versions": {"python": "3.12", "qiskit": "2.6.1", "qiskit_aer": "0.18.0"}}


def _run_with_fakes(**kwargs):
    fake_circuit = mock.Mock()
    fake_circuit.depth.return_value = 100
    with mock.patch.object(q2_shor, "run_circuit", side_effect=_fake_run), \
            mock.patch("src.gatelist.GateList.to_qiskit", return_value=fake_circuit):
        return q2_shor.run_q2(15, 7, 1024, 4, **kwargs)


def test_run_q2_builds_a_valid_labelled_record():
    record, description = _run_with_fakes()
    assert validate_record(record) == [] and record["label"] == "Aer simulator, toy size"
    assert record["problem"] == {"kind": "shor_iterative", "N": 15, "a": 7, "n_count": 4}
    assert record["circuit"]["qubits"] == 11 and record["circuit"]["clbits"] == 4 and "2n + 3" in description


def test_run_q2_finds_3_and_5_from_the_counts_only():
    record, _ = _run_with_fakes()
    res = record["result"]
    assert [item["factors"] for item in res["factors_found"]] == [[3, 5]] and res["factors_multiply_to_n"]
    assert res["true_period"] == 4 and abs(res["success_rate"] - res["theory_success_rate"]) < 0.06
    assert res["chi_square_vs_theory"]["p_value"] > 0.001


def test_run_q2_toy_size_guard():
    for n in (2, 77, 221):
        with pytest.raises(ValueError):
            q2_shor.run_q2(n)


def test_save_run_writes_the_description_and_the_record(tmp_path):
    from src.evidence import load_runs
    record, description = _run_with_fakes()
    q2_shor.save_run(record, description, tmp_path / "runs.json", root=tmp_path)
    assert (tmp_path / record["circuit_diagram"]).read_text(encoding="utf-8").strip() == description.strip()
    assert [r["id"] for r in load_runs(tmp_path / "runs.json")] == [record["id"]]


def test_an_invalid_record_writes_nothing(tmp_path):
    record, description = _run_with_fakes()
    record["label"] = "real hardware"
    with pytest.raises(ValueError):
        q2_shor.save_run(record, description, tmp_path / "runs.json", root=tmp_path)
    assert list(tmp_path.iterdir()) == []
