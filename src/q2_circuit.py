"""q2_circuit.py - Shor's order finding with gate-level modular arithmetic (Q2, Week 3 Day 1). Builder only.

Same algorithm as Q1 (src/q1_circuit.py), but the controlled multiplications are NOT matrices built from pow():
they come from src/q2_arith.py (Beauregard 2003): QFT adders, modular adders, controlled multipliers, all made of
H, X, CX, SWAP, CSWAP and controlled-phase gates.

    exponent (counting) register   n_count qubits, each starts in H; qubit k controls multiplication by a^(2^k) mod N
    work register                  |1>, becomes |a^e mod N>
    helper registers               overflow qubit and flag, returned to 0
    then                           inverse QFT on the counting register and measurement

Nothing here computes the period or the factors; they come only from the measured outcomes (post-processing is in
src/q2_shor.py). This module is scanned by src/static_guard.py.

Honest label for reports: "gate-level modular arithmetic (Beauregard), Aer simulator, toy size".
"""
from __future__ import annotations

from qiskit import QuantumCircuit

from .gatelist import GateList
from .q1_circuit import qft_dagger
from .q2_arith import modexp_circuit

CONSTRUCTION = "gate-level modular arithmetic (Beauregard 2003, src/q2_arith.py); inverse QFT from H, CP, SWAP"


def total_qubits(n_mod: int, n_count: int) -> int:
    """Qubits of the whole circuit: counting register + x (n) + b (n + 1) + flag = n_count + 2n + 2."""
    return n_count + 2 * n_mod.bit_length() + 2


def build_shor_gate_circuit(a: int, n: int, n_count: int) -> QuantumCircuit:
    """Build the order-finding circuit for modulus n and base a (not run)."""
    if not 1 < a < n:
        raise ValueError(f"a must satisfy 1 < a < N (a={a}, N={n})")
    modexp, layout = modexp_circuit(a, n, n_count)             # rejects an a that is not invertible mod n
    gates = GateList(layout.total)
    for qubit in layout.exponent:
        gates.h(qubit)
    gates.extend(modexp)
    circuit = QuantumCircuit(layout.total, n_count)
    circuit.compose(gates.to_qiskit(), inplace=True)
    circuit.append(qft_dagger(n_count), list(layout.exponent))
    circuit.measure(list(layout.exponent), range(n_count))
    return circuit
