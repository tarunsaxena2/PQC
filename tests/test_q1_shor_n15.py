"""Tests for src/q1_shor_n15.py: the gate circuit is checked on every basis state, then run on Aer (fast)."""
import pytest
from qiskit.quantum_info import Operator

from src.evidence import validate_record
from src.q1_shor_n15 import (build_shor_circuit, controlled_u, multiplier_circuit, qft_dagger, run_q1)
from src.shor_core import COPRIME_A, N15, PATTERNS, UNITS, apply_pattern, multiplier_for


@pytest.mark.parametrize("m", UNITS)
def test_multiplier_circuit_matches_arithmetic_on_every_basis_state(m):
    matrix = Operator(multiplier_circuit(m)).data              # column x is the output for input |x>
    for x in range(16):
        # states 1..14 are the ones Shor's circuit reaches: plain arithmetic. 0 and 15: the pattern data.
        expected = (m * x) % N15 if 1 <= x <= N15 - 1 else apply_pattern(PATTERNS[m], x)
        for y in range(16):
            assert abs(matrix[y, x]) == pytest.approx(1.0 if y == expected else 0.0)


@pytest.mark.parametrize("power", [1, 2, 4, 8])
def test_controlled_gate_acts_only_when_control_is_one(power):
    a = 7
    m = multiplier_for(a, power)
    gate = controlled_u(a, power)
    if m == 1:
        assert gate is None                                    # identity: left out of the circuit
        return
    from qiskit import QuantumCircuit
    qc = QuantumCircuit(5)
    qc.append(gate, [0, 1, 2, 3, 4])                           # qubit 0 = control, qubits 1..4 = work
    matrix = Operator(qc).data
    for control in (0, 1):
        for x in range(16):
            if not control:
                y = x
            else:
                y = (m * x) % N15 if 1 <= x <= N15 - 1 else apply_pattern(PATTERNS[m], x)
            assert abs(matrix[2 * y + control, 2 * x + control]) == pytest.approx(1.0)


def test_qft_dagger_inverts_the_qft_on_a_basis_state():
    from qiskit import QuantumCircuit
    from qiskit.quantum_info import Statevector
    n = 4
    # uniform phase state for k/16 with k = 4 must come back as |4>
    qc = QuantumCircuit(n)
    for q in range(n):
        qc.h(q)
        qc.p(2 * 3.141592653589793 * 4 / 16 * (2 ** q), q)
    qc.append(qft_dagger(n), range(n))
    probs = Statevector(qc).probabilities_dict()
    assert probs.get("0100", 0) == pytest.approx(1.0, abs=1e-9)


def test_circuit_shape():
    qc = build_shor_circuit(7, 4)
    assert qc.num_qubits == 8 and qc.num_clbits == 4
    assert qc.count_ops().get("measure") == 4


def test_a_sharing_a_factor_is_rejected():
    with pytest.raises(ValueError):
        build_shor_circuit(5)


@pytest.fixture(scope="module")
def record():
    return run_q1(shots=512)


def test_record_is_valid_and_labelled(record):
    assert validate_record(record) == []
    assert record["label"] == "Aer simulator, toy size"
    assert record["problem"] == {"kind": "shor", "N": 15, "a": 7, "n_count": 4}


def test_only_the_four_ideal_outcomes_appear(record):
    assert {int(b, 2) for b in record["counts"]} <= {0, 4, 8, 12}


def test_every_success_is_exactly_3_and_5(record):
    res = record["result"]
    assert res["factors_expected"] == [3, 5] and res["true_period"] == 4
    assert 0 < res["success_shots"] < record["shots"]
    assert res["theory_success_rate"] == 0.5


def test_counts_fit_theory(record):
    chi = record["result"]["chi_square_vs_theory"]
    assert chi["unexpected_outcomes"] == []
    assert chi["p_value"] > 0.001                              # a correct circuit fails this about 1 in 1000


def test_same_seed_gives_the_same_counts(record):
    again = run_q1(shots=512)
    assert again["counts"] == record["counts"] and again["seed"] == record["seed"]
