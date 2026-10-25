"""q1_circuit.py - generic circuit builder for Shor's order finding (Q1). Builder only: no running, no theory.

For any N and any a that is invertible mod N:

    counting register  n_count qubits, each starts in H
    work register      bit_length(N) qubits, starts as |1>
    qubit k controls   U^(2^k), where U multiplies the work register by a (mod N)
    then               inverse QFT (H, controlled-phase and SWAP gates) and measurement

U^(2^k) is the permutation x -> (a^(2^k) * x) mod N on the states x < N (other states unchanged), built as a
unitary matrix. The controlled version is also built directly as one matrix (identity when the control is 0, U when
it is 1); Aer simulates such a gate as it is, without breaking it into elementary gates first. Computing a^(2^k) mod N with pow() is the oracle the algorithm is given; plan v3 rule 8 allows it
in Q1. This does not scale (the matrix has 2^w x 2^w entries) and is not a gate-level arithmetic circuit: that is
Q2. Nothing here computes the period or the factors; they come only from measured outcomes.

Honest label for reports: "matrix oracle from pow(a, x, N), toy size".
The same code runs for every N; there is no pattern that belongs to one N.
"""
from __future__ import annotations

import math

import numpy as np
from qiskit import QuantumCircuit
from qiskit.circuit.library import UnitaryGate

CONSTRUCTION = "matrix oracle built from pow(a, x, N) (plan v3 rule 8, Q1); inverse QFT from H, CP, SWAP"


def work_qubits(n: int) -> int:
    """Number of work-register qubits for modulus n."""
    return n.bit_length()


def multiplier_matrix(m: int, n: int) -> np.ndarray:
    """Permutation matrix of x -> (m * x) mod n for x < n; states n .. 2^w - 1 are left alone."""
    try:
        pow(m, -1, n)
    except ValueError:
        raise ValueError(f"m={m} is not invertible mod {n}; the factors are already known") from None
    size = 2 ** work_qubits(n)
    matrix = np.zeros((size, size))
    for x in range(size):
        matrix[(m * x) % n if x < n else x, x] = 1.0
    return matrix


def controlled_matrix(m: int, n: int) -> np.ndarray:
    """Matrix of 'multiply by m mod n if the control is 1'. Qubit 0 is the control, qubits 1.. the work register."""
    u = multiplier_matrix(m, n)
    size = len(u)
    matrix = np.zeros((2 * size, 2 * size))
    for x in range(size):
        matrix[2 * x, 2 * x] = 1.0                                 # control 0: nothing happens
    for x in range(size):
        y = int(np.argmax(u[:, x]))
        matrix[2 * y + 1, 2 * x + 1] = 1.0                         # control 1: x -> m x mod n
    return matrix


def multiplier_circuit(m: int, n: int) -> QuantumCircuit:
    """Work-register circuit for 'multiply by m mod n' (not controlled)."""
    circuit = QuantumCircuit(work_qubits(n))
    circuit.append(UnitaryGate(multiplier_matrix(m, n), label=f"x{m} mod {n}"), range(work_qubits(n)))
    return circuit


def controlled_u(a: int, power: int, n: int):
    """Controlled gate for U^power (multiply by a^power mod n). Qubit order: [control, work0, work1, ...].

    Returns None when a^power = 1 (mod n): that gate does nothing, so the circuit leaves it out.
    """
    m = pow(a, power, n)
    if m == 1:
        return None
    return UnitaryGate(controlled_matrix(m, n), label=f"c-x{m} mod {n}")


def qft_dagger(n: int):
    """Inverse quantum Fourier transform on n qubits, as a gate."""
    circuit = QuantumCircuit(n)
    for qubit in range(n // 2):
        circuit.swap(qubit, n - qubit - 1)
    for j in range(n):
        for m in range(j):
            circuit.cp(-math.pi / float(2 ** (j - m)), m, j)
        circuit.h(j)
    circuit.name = "QFT_dagger"
    return circuit.to_gate()


def build_shor_circuit(a: int, n: int, n_count: int) -> QuantumCircuit:
    """Build the order-finding circuit for modulus n and base a (not run)."""
    if not 1 < a < n:
        raise ValueError(f"a must satisfy 1 < a < N (a={a}, N={n})")
    multiplier_matrix(a, n)                                    # rejects an a that is not invertible mod n
    width = work_qubits(n)
    circuit = QuantumCircuit(n_count + width, n_count)
    work = list(range(n_count, n_count + width))
    for q in range(n_count):
        circuit.h(q)
    circuit.x(work[0])                                         # work register starts as |1>
    for q in range(n_count):
        gate = controlled_u(a, 2 ** q, n)
        if gate is not None:
            circuit.append(gate, [q] + work)
    circuit.append(qft_dagger(n_count), range(n_count))
    circuit.measure(range(n_count), range(n_count))
    return circuit
