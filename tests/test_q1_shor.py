"""Tests for src/q1_circuit.py and src/q1_shor.py: the generic circuit is checked on every basis state with the
Q12 harness, then run on Aer for N = 15 and N = 21 with the same code (fast)."""
import copy
import math

import numpy as np
import pytest
from qiskit import QuantumCircuit
from qiskit.quantum_info import Statevector

from src.evidence import load_runs
from src.q12_harness import check_circuit, pack
from src.q1_circuit import (build_shor_circuit, controlled_matrix, controlled_u, multiplier_circuit,
                            multiplier_matrix, qft_dagger, work_qubits)
from src.q1_shor import run_q1, save_run
from src.shor_core import PATTERNS, UNITS, apply_pattern


def _units(n):
    return [m for m in range(1, n) if math.gcd(m, n) == 1]


def _times(m, n):
    return lambda x: (m * x) % n if x < n else x


# ----------------------------------------------------------------------------- the multiplier unitary
@pytest.mark.parametrize("n", [15, 21, 35])
def test_multiplier_matrix_is_a_permutation_matrix(n):
    for m in _units(n):
        matrix = multiplier_matrix(m, n)
        assert matrix.shape == (2 ** work_qubits(n),) * 2
        assert (matrix.sum(axis=0) == 1).all() and (matrix.sum(axis=1) == 1).all()
        assert np.allclose(matrix @ matrix.T, np.eye(len(matrix)))


@pytest.mark.parametrize("n", [15, 21])
def test_every_multiplier_circuit_matches_arithmetic_on_every_basis_state(n):
    for m in _units(n):
        report = check_circuit(multiplier_circuit(m, n), _times(m, n))
        assert report["passed"] and report["states_checked"] == 2 ** work_qubits(n)


@pytest.mark.parametrize("m", UNITS)
def test_generic_circuit_agrees_with_the_hand_compiled_n15_reference(m):
    report = check_circuit(multiplier_circuit(m, 15), lambda x: apply_pattern(PATTERNS[m], x), inputs=range(1, 15))
    assert report["passed"]


def test_an_a_that_is_not_invertible_is_rejected():
    with pytest.raises(ValueError):
        multiplier_matrix(3, 15)
    with pytest.raises(ValueError):
        build_shor_circuit(5, 15, 4)
    with pytest.raises(ValueError):
        build_shor_circuit(15, 15, 4)
    with pytest.raises(ValueError):
        build_shor_circuit(1, 15, 4)


@pytest.mark.parametrize("a,power,n", [(7, 2, 15), (7, 1, 15), (2, 4, 21), (5, 2, 21)])
def test_controlled_gate_acts_only_when_control_is_one(a, power, n):
    m, width = pow(a, power, n), work_qubits(n)
    circuit = QuantumCircuit(1 + width)
    circuit.append(controlled_u(a, power, n), list(range(1 + width)))     # qubit 0 = control
    inputs = [pack((c, 1), (x, width)) for c in (0, 1) for x in range(2 ** width)]
    expected = lambda i: pack((i & 1, 1), (_times(m, n)(i >> 1) if i & 1 else i >> 1, width))
    assert check_circuit(circuit, expected, inputs)["passed"]


def test_a_gate_that_does_nothing_is_left_out():
    assert controlled_u(7, 4, 15) is None                                   # 7^4 = 1 (mod 15)


@pytest.mark.parametrize("n", [15, 21])
def test_controlled_matrix_is_a_permutation_with_the_control_in_qubit_0(n):
    for m in _units(n):
        c, u = controlled_matrix(m, n), multiplier_matrix(m, n)
        assert np.allclose(c @ c.T, np.eye(len(c)))
        assert np.allclose(c[0::2, 0::2], np.eye(len(u)))               # control 0: identity on the work register
        assert np.allclose(c[1::2, 1::2], u) and not c[0::2, 1::2].any() and not c[1::2, 0::2].any()


# ----------------------------------------------------------------------------- QFT and circuit shape
def test_qft_dagger_returns_a_phase_state_to_its_basis_state():
    n = 4
    circuit = QuantumCircuit(n)
    for q in range(n):
        circuit.h(q)
        circuit.p(2 * math.pi * 4 / 16 * (2 ** q), q)                       # phase k/16 with k = 4
    circuit.append(qft_dagger(n), range(n))
    assert Statevector(circuit).probabilities_dict().get("0100", 0) == pytest.approx(1.0, abs=1e-9)


@pytest.mark.parametrize("a,n,t,qubits", [(7, 15, 4, 8), (2, 21, 8, 13)])
def test_circuit_shape(a, n, t, qubits):
    circuit = build_shor_circuit(a, n, t)
    assert circuit.num_qubits == qubits and circuit.num_clbits == t and circuit.count_ops().get("measure") == t


# ----------------------------------------------------------------------------- runs on Aer
@pytest.fixture(scope="module")
def run15():
    return run_q1(15, 7, 1024)


@pytest.fixture(scope="module")
def run21():
    return run_q1(21, 2, 2048)


def _factor_sets(record):
    return {tuple(item["factors"]) for item in record["result"]["factors_found"]}


def test_records_are_valid_and_labelled(run15, run21):
    from src.evidence import validate_record
    for record, _ in (run15, run21):
        assert validate_record(record) == [] and record["label"] == "Aer simulator, toy size"
        assert record["seed_simulator"] == record["seed_transpiler"] == record["seed"]
        assert record["run_time_seconds"] >= 0 and record["circuit_diagram"].startswith("data/quantum_diagrams/")
    assert run15[0]["problem"] == {"kind": "shor", "N": 15, "a": 7, "n_count": 4}
    assert run21[0]["problem"] == {"kind": "shor", "N": 21, "a": 2, "n_count": 8}


def test_n15_finds_3_and_5(run15):
    record, _ = run15
    assert _factor_sets(record) == {(3, 5)} and record["result"]["factors_multiply_to_n"]
    assert record["result"]["true_period"] == 4


def test_n21_finds_3_and_7_with_the_same_code(run21):
    record, _ = run21
    assert _factor_sets(record) == {(3, 7)} and record["result"]["factors_multiply_to_n"]
    assert record["result"]["true_period"] == 6


def test_change_the_question_changes_the_answer(run15, run21):
    assert _factor_sets(run15[0]) != _factor_sets(run21[0])


@pytest.mark.parametrize("which", ["run15", "run21"])
def test_counts_fit_theory_and_success_rate_matches(which, request):
    record, _ = request.getfixturevalue(which)
    res = record["result"]
    assert res["chi_square_vs_theory"]["impossible_outcome_shots"] == 0
    assert res["chi_square_vs_theory"]["p_value"] > 0.001                   # a correct circuit fails about 1 in 1000
    assert abs(res["success_rate"] - res["theory_success_rate"]) < 0.06


def test_same_seed_gives_the_same_counts(run15):
    again, _ = run_q1(15, 7, 1024)
    assert again["counts"] == run15[0]["counts"]


def test_toy_size_guard():
    for n in (2, 77, 221):
        with pytest.raises(ValueError):
            run_q1(n)


def test_diagram_text_is_a_diagram(run15):
    assert len(run15[1]) > 100 and "q_0" in run15[1]


# ----------------------------------------------------------------------------- saving
def test_save_run_writes_the_diagram_and_the_record(run15, tmp_path):
    record, diagram = copy.deepcopy(run15[0]), run15[1]
    runs = tmp_path / "quantum_runs.json"
    save_run(record, diagram, runs, root=tmp_path)
    assert (tmp_path / record["circuit_diagram"]).read_text(encoding="utf-8").strip() == diagram.strip()
    assert [r["id"] for r in load_runs(runs)] == [record["id"]]


def test_an_invalid_record_writes_no_diagram_and_no_record(run15, tmp_path):
    record = copy.deepcopy(run15[0])
    record["label"] = "real hardware"
    with pytest.raises(ValueError):
        save_run(record, run15[1], tmp_path / "quantum_runs.json", root=tmp_path)
    assert list(tmp_path.iterdir()) == []
