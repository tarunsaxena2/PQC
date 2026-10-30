"""gatelist.py - a plain list of gates, a numpy simulator for it, and a converter to Qiskit.

The Q2 and Q3 builders write into a GateList. That gives three things:
    inverse()            the exact inverse circuit (subtraction, uncomputing),
    simulate(), outcome_distribution()
                         a second, independent simulation method (numpy, no Qiskit) for rule 9 cross-checks,
    to_qiskit()          the same gates as a Qiskit circuit, run on Aer.

Gates (qubit 0 is the least significant bit of a basis index, as in Qiskit):
    h q | x q | cx c t | swap a b | cswap c a b | p q lam | cp c t lam | mcp (c1, c2, ...) t lam
    mcx (c1, ...) t      written as H, phase pi, H (so Qiskit only needs h, p, cp, mcp)
A phase gate multiplies the amplitude by exp(i lam) when all its controls and its target are 1.

Dynamic operations (iterative phase estimation, plan v3 Q2):
    measure q c          measure qubit q into classical bit c
    reset q              set qubit q to 0
    cphase_if c q lam    phase gate on q, applied only if classical bit c is 1
A circuit with these operations cannot be inverted or simulated as one state: use outcome_distribution(), which follows
every measurement branch exactly and returns the probability of each classical result.
"""
from __future__ import annotations

import math

import numpy as np

_SELF_INVERSE = ("h", "x", "cx", "swap", "cswap")
_DYNAMIC = ("measure", "reset", "cphase_if")


class GateList:
    """Ordered gates on n qubits (and n_clbits classical bits)."""

    def __init__(self, n_qubits: int, n_clbits: int = 0):
        self.n = n_qubits
        self.n_clbits = n_clbits
        self.ops: list = []

    # ----- building
    def _check(self, *qubits):
        for q in qubits:
            if not 0 <= q < self.n:
                raise ValueError(f"qubit {q} is outside 0..{self.n - 1}")
        if len(set(qubits)) != len(qubits):
            raise ValueError(f"a gate needs distinct qubits, got {qubits}")

    def _check_bit(self, c):
        if not 0 <= c < self.n_clbits:
            raise ValueError(f"classical bit {c} is outside 0..{self.n_clbits - 1}")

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

    def mcx(self, controls, t):
        """X on t if all controls are 1 (x, cx, or H + phase pi + H)."""
        controls = tuple(controls)
        if not controls:
            self.x(t)
        elif len(controls) == 1:
            self.cx(controls[0], t)
        else:
            self.h(t)
            self.mcp(controls, t, math.pi)
            self.h(t)

    def measure(self, q, c):
        self._check(q)
        self._check_bit(c)
        self.ops.append(("measure", q, c))

    def reset(self, q):
        self._check(q)
        self.ops.append(("reset", q))

    def cphase_if(self, c, q, lam):
        self._check(q)
        self._check_bit(c)
        self.ops.append(("cphase_if", c, q, float(lam)))

    def extend(self, other: "GateList"):
        if other.n != self.n:
            raise ValueError("gate lists must have the same number of qubits")
        self.ops.extend(other.ops)

    # ----- inspecting
    @property
    def is_dynamic(self) -> bool:
        return any(op[0] in _DYNAMIC for op in self.ops)

    def inverse(self) -> "GateList":
        """The exact inverse: gates in reverse order, phase angles negated."""
        if self.is_dynamic:
            raise ValueError("a circuit with measurement, reset or classical control cannot be inverted")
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
    def _apply(self, op, state, sim):
        """Apply one unitary operation to a state vector."""
        kind = op[0]
        idx, bit = sim["idx"], sim["bit"]
        if kind == "x":
            return state[idx ^ (1 << op[1])]
        if kind == "cx":
            return np.where(bit(op[1]), state[idx ^ (1 << op[2])], state)
        if kind == "swap":
            a, b = op[1], op[2]
            differ = (bit(a) ^ bit(b)).astype(np.int64)
            return state[idx ^ ((differ << a) | (differ << b))]
        if kind == "cswap":
            c, a, b = op[1], op[2], op[3]
            differ = ((bit(a) ^ bit(b)) & bit(c)).astype(np.int64)
            return state[idx ^ ((differ << a) | (differ << b))]
        if kind == "h":
            q = op[1]
            zero, one = state[idx & ~(1 << q)], state[idx | (1 << q)]
            return np.where(bit(q), zero - one, zero + one) / math.sqrt(2)
        qubits = [op[1]] if kind == "p" else ([op[1], op[2]] if kind == "cp" else [*op[1], op[2]])
        active = sim["mask"](tuple(qubits))
        return np.where(active, state * np.exp(1j * op[-1]), state)

    def _sim_tools(self):
        size = 2 ** self.n
        idx = np.arange(size)
        bits = [((idx >> q) & 1).astype(bool) for q in range(self.n)]
        masks: dict = {}

        def mask(qubits):
            if qubits not in masks:
                if len(masks) > 200:
                    masks.clear()
                m = np.ones(size, dtype=bool)
                for q in qubits:
                    m &= bits[q]
                masks[qubits] = m
            return masks[qubits]

        return {"idx": idx, "bit": lambda q: bits[q], "mask": mask}

    def simulate(self, index: int) -> np.ndarray:
        """Final state vector for the input basis state |index> (circuits without measurement)."""
        if self.is_dynamic:
            raise ValueError("use outcome_distribution() for a circuit with measurement, reset or classical control")
        size = 2 ** self.n
        if not 0 <= index < size:
            raise ValueError("index outside the register")
        state = np.zeros(size, dtype=complex)
        state[index] = 1.0
        sim = self._sim_tools()
        for op in self.ops:
            state = self._apply(op, state, sim)
        return state

    def outcome_distribution(self, index: int = 0) -> dict:
        """Exact probability of every classical result {integer: probability}, following every measurement branch.

        Classical bit c has weight 2^c in the integer, as in Qiskit's counts. Start state: basis state |index>.
        """
        size = 2 ** self.n
        if not 0 <= index < size:
            raise ValueError("index outside the register")
        sim = self._sim_tools()
        start = np.zeros(size, dtype=complex)
        start[index] = 1.0
        distribution: dict = {}
        stack = [(0, 1.0, start, 0)]
        while stack:
            i, prob, state, clbits = stack.pop()
            while i < len(self.ops):
                op = self.ops[i]
                kind = op[0]
                if kind in ("measure", "reset"):
                    q = op[1]
                    one = sim["bit"](q)
                    p1 = float(np.sum(np.abs(state[one]) ** 2))
                    branches = []
                    for outcome, p in ((0, 1.0 - p1), (1, p1)):
                        if p > 1e-15:
                            keep = one if outcome else ~one
                            collapsed = np.where(keep, state, 0) / math.sqrt(p)
                            if kind == "reset" and outcome == 1:
                                collapsed = collapsed[sim["idx"] ^ (1 << q)]       # flip the qubit back to 0
                            cl = clbits if kind == "reset" else (clbits & ~(1 << op[2])) | (outcome << op[2])
                            branches.append((prob * p, collapsed, cl))
                    for extra in branches[1:]:
                        stack.append((i + 1, extra[0], extra[1], extra[2]))
                    prob, state, clbits = branches[0]
                elif kind == "cphase_if":
                    if (clbits >> op[1]) & 1:
                        state = self._apply(("p", op[2], op[3]), state, sim)
                else:
                    state = self._apply(op, state, sim)
                i += 1
            distribution[clbits] = distribution.get(clbits, 0.0) + prob
        return distribution

    # ----- converting
    def to_qiskit(self, measure_qubits=None):
        """The same gates as a Qiskit QuantumCircuit.

        measure_qubits: optional list of qubits measured at the end, qubit measure_qubits[i] into classical bit i.
        """
        from qiskit import QuantumCircuit

        n_cl = max(self.n_clbits, len(measure_qubits or ()))
        circuit = QuantumCircuit(self.n, n_cl)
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
            elif kind == "mcp":
                circuit.mcp(op[3], list(op[1]), op[2])
            elif kind == "measure":
                circuit.measure(op[1], op[2])
            elif kind == "reset":
                circuit.reset(op[1])
            else:                                                   # cphase_if
                with circuit.if_test((circuit.clbits[op[1]], 1)):
                    circuit.p(op[3], op[2])
        for i, q in enumerate(measure_qubits or ()):
            circuit.measure(q, i)
        return circuit
