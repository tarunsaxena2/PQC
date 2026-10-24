"""q12_harness.py - truth-table harness for reversible (arithmetic) circuits (Q12).

A reversible arithmetic block (a modular adder, a controlled multiplier, ...) must turn every basis state
|x> into exactly one basis state |f(x)>. The harness runs the block on chosen basis states and checks, for
each input:

    1. the output is one basis state (not a superposition),
    2. that state is the one a plain classical function expects,
    3. helper (ancilla) qubits are back at 0 when the expected output says so (reported separately).

Index convention: qubit 0 is the least significant bit of the index, as in Qiskit. pack() builds an
index from register values.

    check_circuit(circuit, expected, inputs=None, ancilla_mask=0)   run a Qiskit circuit
    check_basis_map(simulate, n_qubits, expected, ...)             same check for any simulator function
    pack((value, width), ...)                                       register values -> basis index

The circuit must have no measurements. Cost: one statevector run per input, so use it on one block at a
time (about 14 qubits or fewer), not on a whole Shor circuit.
"""
from __future__ import annotations

import numpy as np

TOL = 1e-9
MAX_QUBITS_FOR_ALL_INPUTS = 14


def pack(*fields) -> int:
    """Build a basis index from (value, width) pairs, first pair = lowest qubits."""
    index = shift = 0
    for value, width in fields:
        if not 0 <= value < 2 ** width:
            raise ValueError(f"value {value} does not fit in {width} bits")
        index |= value << shift
        shift += width
    return index


def check_basis_map(simulate, n_qubits: int, expected, inputs=None, *, ancilla_mask: int = 0,
                    max_failures: int = 20, tol: float = TOL) -> dict:
    """Check a block on basis states.

    simulate(index)  -> final state vector (numpy array, length 2**n_qubits) for input |index>
    expected(index)  -> index of the output basis state a classical model predicts
    inputs           -> indices to test (default: all, allowed up to 14 qubits)
    ancilla_mask     -> bit mask of helper qubits; a wrong output with any of these bits set is reported
                        as "ancilla not returned to 0"
    """
    if inputs is None:
        if n_qubits > MAX_QUBITS_FOR_ALL_INPUTS:
            raise ValueError(f"{n_qubits} qubits: give the inputs to test explicitly")
        inputs = range(2 ** n_qubits)
    inputs = list(inputs)
    failures, failure_count = [], 0
    for x in inputs:
        state = np.asarray(simulate(x))
        probabilities = np.abs(state) ** 2
        got = int(np.argmax(probabilities))
        want = int(expected(x))
        reason = None
        if abs(probabilities[got] - 1.0) > tol:
            reason = f"output is a superposition (largest probability {probabilities[got]:.6f})"
        elif got != want:
            reason = "ancilla not returned to 0" if got & ancilla_mask else "wrong output state"
        if reason:
            failure_count += 1
            if len(failures) < max_failures:
                failures.append({"input": x, "expected": want, "got": got, "reason": reason})
    return {"n_qubits": n_qubits, "states_checked": len(inputs), "passed": failure_count == 0,
            "failure_count": failure_count, "failures": failures}


def circuit_simulator(circuit):
    """Return simulate(index) for a Qiskit circuit without measurements."""
    from qiskit.quantum_info import Statevector

    size = 2 ** circuit.num_qubits

    def simulate(index):
        return Statevector.from_int(index, size).evolve(circuit).data

    return simulate


def check_circuit(circuit, expected, inputs=None, *, ancilla_mask: int = 0, **kwargs) -> dict:
    """check_basis_map() for a Qiskit circuit."""
    return check_basis_map(circuit_simulator(circuit), circuit.num_qubits, expected, inputs,
                           ancilla_mask=ancilla_mask, **kwargs)
