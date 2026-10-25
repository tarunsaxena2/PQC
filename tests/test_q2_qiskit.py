"""Q2 circuits on Qiskit: the same gates run through Qiskit's statevector must give the same states as the numpy
simulator (rule 9: a second simulation method), and the truth table must pass on the Qiskit circuit."""
import numpy as np
import pytest
from qiskit.quantum_info import Statevector

from src.gatelist import GateList
from src.q12_harness import check_circuit, pack
from src.q2_arith import add_const, cmult_add, modular_add_const


def _modadd(a, n_mod=15):
    n = n_mod.bit_length()
    gl = GateList(3 + n + 1)
    modular_add_const(gl, (0, 1), list(range(2, 3 + n)), 3 + n, a, n_mod)
    return gl, n


def test_qiskit_circuit_has_the_same_gates():
    gl, _ = _modadd(7)
    circuit = gl.to_qiskit()
    assert circuit.num_qubits == gl.n and sum(circuit.count_ops().values()) == len(gl)


@pytest.mark.parametrize("index", [0b000011, 0b110011, 0b101111 & 0xFF, 0b10101])
def test_qiskit_and_numpy_give_the_same_state_for_the_modular_adder(index):
    gl, _ = _modadd(7)
    qiskit_state = Statevector.from_int(index, 2 ** gl.n).evolve(gl.to_qiskit()).data
    assert np.allclose(qiskit_state, gl.simulate(index), atol=1e-9)


def test_qiskit_truth_table_of_the_modular_adder():
    gl, n = _modadd(7)
    inputs = [pack((c, 2), (b, n + 1)) for c in range(4) for b in range(15)]
    expected = lambda i: (i & 3) | (((((i >> 2) + 7) % 15) if (i & 3) == 3 else (i >> 2)) << 2)
    assert check_circuit(gl.to_qiskit(), expected, inputs, ancilla_mask=1 << (n + 2))["passed"]


def test_qiskit_truth_table_of_the_qft_adder():
    gl = GateList(4)
    add_const(gl, [0, 1, 2, 3], 11)
    assert check_circuit(gl.to_qiskit(), lambda b: (b + 11) % 16)["passed"]


def test_qiskit_and_numpy_agree_on_the_controlled_multiply_add():
    n = 4
    gl = GateList(3 + 2 * n)
    cmult_add(gl, 0, list(range(1, 1 + n)), list(range(1 + n, 2 + 2 * n)), 2 + 2 * n, 7, 15)
    index = pack((1, 1), (6, n), (3, n + 1))
    qiskit_state = Statevector.from_int(index, 2 ** gl.n).evolve(gl.to_qiskit()).data
    assert np.allclose(qiskit_state, gl.simulate(index), atol=1e-9)
    assert int(np.abs(qiskit_state).argmax()) == pack((1, 1), (6, n), ((3 + 7 * 6) % 15, n + 1))
