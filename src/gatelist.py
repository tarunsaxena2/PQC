"""gatelist.py - a plain list of gates, a numpy simulator for it, and a converter to Qiskit.

The Q2 arithmetic builders (src/q2_arith.py) write into a GateList. That gives three things:
    inverse()      the exact inverse circuit (needed for subtraction and uncomputing),
    simulate()     a second, independent simulation method (numpy, no Qiskit) for rule 9 cross-checks,
    to_qiskit()    the same gates as a Qiskit circuit, run on Aer.

Gates (qubit 0 is the least significant bit of a basis index, as in Qiskit):
    h q | x q | cx c t | swap a b | cswap c a b | p q lam | cp c t lam | mcp (c1, c2, ...) t lam
A phase gate multiplies the amplitude by exp(i lam) when all its controls and its target are 1.
"""
from __future__ import annotations

import math

import numpy as np

_SELF_INVERSE = ("h", "x", "cx", "swap", "cswap")


class GateList:
    """Ordered gates on n qubits."""

    def __init__(self, n_qubits: int):
        self.n = n_qubits
        self.ops: list = []

    # ----- building
    def _check(self, *qubits):
        for q in qubits:
            if not 0 <= q < self.n:
                raise ValueError(f"qubit {q} is outside 0..{self.n - 1}")
        if len(set(qubits)) != len(qubits):
            raise ValueError(f"a gate needs distinct qubits, got {qubits}")

    def h(self, q):
        self._check(q)
        self.ops.append(("h", q))

    def x(self, q):
        self._check(q)
        self.ops.append(("x", q))

    def cx(self, c, t):
        self._check(c, t)
        self.ops.append(("cx", c, t))

    def swap(self, a, b):
        self._check(a, b)
        self.ops.append(("swap", a, b))

    def cswap(self, c, a, b):
        self._check(c, a, b)
        self.ops.append(("cswap", c, a, b))

    def p(self, q, lam):
        self._check(q)
        self.ops.append(("p", q, float(lam)))

    def cp(self, c, t, lam):
        self._check(c, t)
        self.ops.append(("cp", c, t, float(lam)))

    def mcp(self, controls, t, lam):
        self._check(t, *controls)
        self.ops.append(("mcp", tuple(controls), t, float(lam)))

    def phase(self, controls, t, lam):
        """Phase gate with 0, 1 or more controls (picks p, cp or mcp)."""
        controls = tuple(controls)
        if not controls:
            self.p(t, lam)
        elif len(controls) == 1:
            self.cp(controls[0], t, lam)
        else:
            self.mcp(controls, t, lam)

    def extend(self, other: "GateList"):
        if other.n != self.n:
            raise ValueError("gate lists must have the same number of qubits")
        self.ops.extend(other.ops)

    # ----- inspecting
    def inverse(self) -> "GateList":
        """The exact inverse: gates in reverse order, phase angles negated."""
        inv = GateList(self.n)
        for op in reversed(self.ops):
            if op[0] in _SELF_INVERSE:
                inv.ops.append(op)
            elif op[0] == "p":
                inv.ops.append(("p", op[1], -op[2]))
            elif op[0] == "cp":
                inv.ops.append(("cp", op[1], op[2], -op[3]))
            else:
                inv.ops.append(("mcp", op[1], op[2], -op[3]))
        return inv

    def count_ops(self) -> dict:
        counts: dict = {}
        for op in self.ops:
            counts[op[0]] = counts.get(op[0], 0) + 1
        return counts

    def __len__(self):
        return len(self.ops)

    # ----- simulating (second method, numpy only)
    def simulate(self, index: int) -> np.ndarray:
        """Final state vector for the input basis state |index>."""
        size = 2 ** self.n
        if not 0 <= index < size:
            raise ValueError("index outside the register")
        state = np.zeros(size, dtype=complex)
        state[index] = 1.0
        idx = np.arange(size)
        bit = lambda q: (idx >> q) & 1
        for op in self.ops:
            kind = op[0]
            if kind == "x":
                state = state[idx ^ (1 << op[1])]
            elif kind == "cx":
                state = np.where(bit(op[1]) == 1, state[idx ^ (1 << op[2])], state)
            elif kind == "swap":
                a, b = op[1], op[2]
                swapped = idx ^ (((bit(a) ^ bit(b)) << a) | ((bit(a) ^ bit(b)) << b))
                state = state[swapped]
            elif kind == "cswap":
                c, a, b = op[1], op[2], op[3]
                differ = (bit(a) ^ bit(b)) & bit(c)
                state = state[idx ^ ((differ << a) | (differ << b))]
            elif kind == "h":
                q = op[1]
                zero, one = state[idx & ~(1 << q)], state[idx | (1 << q)]
                state = np.where(bit(q) == 1, zero - one, zero + one) / math.sqrt(2)
            else:                                                   # p, cp, mcp
                lam = op[-1]
                qubits = [op[1]] if kind == "p" else ([op[1], op[2]] if kind == "cp" else [*op[1], op[2]])
                active = np.ones(size, dtype=bool)
                for q in qubits:
                    active &= bit(q) == 1
                state = np.where(active, state * np.exp(1j * lam), state)
        return state

    # ----- converting
    def to_qiskit(self):
        """The same gates as a Qiskit QuantumCircuit (no measurements)."""
        from qiskit import QuantumCircuit

        circuit = QuantumCircuit(self.n)
        for op in self.ops:
            kind = op[0]
            if kind == "h":
                circuit.h(op[1])
            elif kind == "x":
                circuit.x(op[1])
            elif kind == "cx":
                circuit.cx(op[1], op[2])
            elif kind == "swap":
                circuit.swap(op[1], op[2])
            elif kind == "cswap":
                circuit.cswap(op[1], op[2], op[3])
            elif kind == "p":
                circuit.p(op[2], op[1])
            elif kind == "cp":
                circuit.cp(op[3], op[1], op[2])
            else:
                circuit.mcp(op[3], list(op[1]), op[2])
        return circuit
