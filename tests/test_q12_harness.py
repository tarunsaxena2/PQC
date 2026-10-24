"""Tests for src/q12_harness.py. The checking logic is tested with numpy stand-ins (no quantum library);
the Qiskit part is tested on the N = 15 multiplier circuits from Q1."""
import numpy as np
import pytest

from src.q12_harness import check_basis_map, pack

N = 3                                                   # 3 qubits = 8 basis states


def _one_hot(index, size=2 ** N):
    state = np.zeros(size, dtype=complex)
    state[index] = 1.0
    return state


def _simulator_from(mapping):
    return lambda x: _one_hot(mapping(x))


def test_correct_permutation_passes():
    report = check_basis_map(_simulator_from(lambda x: (x + 1) % 8), N, lambda x: (x + 1) % 8)
    assert report["passed"] and report["states_checked"] == 8 and report["failures"] == []


def test_wrong_output_is_reported_with_input_expected_and_got():
    report = check_basis_map(_simulator_from(lambda x: 5 if x == 2 else x), N, lambda x: x)
    assert not report["passed"] and report["failure_count"] == 1
    assert report["failures"][0] == {"input": 2, "expected": 2, "got": 5, "reason": "wrong output state"}


def test_a_phase_only_difference_is_not_a_failure():
    report = check_basis_map(lambda x: -1j * _one_hot(x), N, lambda x: x)
    assert report["passed"]


def test_superposition_is_a_failure():
    def simulate(x):
        state = np.zeros(8, dtype=complex)
        state[x] = state[(x + 1) % 8] = 1 / np.sqrt(2)
        return state
    report = check_basis_map(simulate, N, lambda x: x)
    assert not report["passed"] and "superposition" in report["failures"][0]["reason"]


def test_dirty_ancilla_is_named():
    ancilla_mask = 0b100                                # qubit 2 is a helper qubit
    report = check_basis_map(_simulator_from(lambda x: x | 0b100 if x == 1 else x), N, lambda x: x,
                             inputs=[0, 1, 2, 3], ancilla_mask=ancilla_mask)
    assert report["failures"][0]["reason"] == "ancilla not returned to 0"
    assert report["states_checked"] == 4 and report["failure_count"] == 1


def test_failure_list_is_capped_but_all_failures_are_counted():
    report = check_basis_map(_simulator_from(lambda x: 0), N, lambda x: x, max_failures=3)
    assert report["failure_count"] == 7 and len(report["failures"]) == 3


def test_too_many_qubits_needs_explicit_inputs():
    with pytest.raises(ValueError):
        check_basis_map(lambda x: None, 15, lambda x: x)


def test_pack_puts_the_first_field_in_the_lowest_bits():
    assert pack((1, 1), (5, 4)) == 1 + 5 * 2          # control bit 1, work register 5
    assert pack((3, 2), (1, 2)) == 3 + 4
    with pytest.raises(ValueError):
        pack((4, 2))


# ----- Qiskit part: the harness must agree with the Q1 multiplier circuits -----
from src.q1_shor_n15 import controlled_u, multiplier_circuit          # noqa: E402
from src.q12_harness import check_circuit                              # noqa: E402
from src.shor_core import N15, PATTERNS, UNITS, apply_pattern          # noqa: E402


def _multiplied(m, x):
    return (m * x) % N15 if 1 <= x <= N15 - 1 else apply_pattern(PATTERNS[m], x)


@pytest.mark.parametrize("m", UNITS)
def test_harness_passes_every_n15_multiplier(m):
    report = check_circuit(multiplier_circuit(m), lambda x: _multiplied(m, x))
    assert report["passed"] and report["states_checked"] == 16


def test_harness_catches_a_broken_multiplier():
    broken = multiplier_circuit(7)
    broken.x(0)                                                    # one extra gate
    report = check_circuit(broken, lambda x: _multiplied(7, x))
    assert not report["passed"] and report["failure_count"] == 16


def test_harness_checks_a_controlled_gate_with_pack():
    from qiskit import QuantumCircuit
    m = 4
    qc = QuantumCircuit(5)
    qc.append(controlled_u(7, 2), [0, 1, 2, 3, 4])               # control = qubit 0, work = qubits 1..4
    inputs = [pack((c, 1), (x, 4)) for c in (0, 1) for x in range(16)]
    expected = lambda i: pack((i & 1, 1), (_multiplied(m, i >> 1) if i & 1 else i >> 1, 4))
    assert check_circuit(qc, expected, inputs)["passed"]
