"""q2_circuit.py - the circuit of Shor's order finding with iterative phase estimation (Q2). Builder only.

One control qubit is used again and again. Every round: H, controlled multiplication by a^(2^m) mod N (Beauregard's gate-level
arithmetic from src/q2_arith.py), a phase correction that depends on the bits measured so far (classical control), H,
measurement into a classical bit, reset. The register count is 2n + 3, as in Beauregard's circuit.

    round r (r = 0 .. t-1) uses the exponent 2^(t-1-r) and measures classical bit r;
    the result y = sum of bit_r * 2^r is the phase estimate y / 2^t.

This module only builds the circuit. It does not run it and does not know the period, the factors or the theory: those come
from the measured counts, after the measurement (src/q2_shor.py, src/shor_core.py). The static guard (plan v3 rule 8) scans it.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from .gatelist import GateList
from .q2_arith import controlled_mult_inplace

CONSTRUCTION = ("gate-level modular arithmetic (Beauregard, 2n+3 qubits), iterative phase estimation with one control "
                "qubit, mid-circuit measurement and reset")


@dataclass(frozen=True)
class IterLayout:
    """Qubit positions of the iterative circuit."""
    n_mod: int
    n: int
    control: int
    x: tuple
    b: tuple
    flag: int
    total: int
    n_count: int


def iterative_layout(n_mod: int, n_count: int) -> IterLayout:
    n = n_mod.bit_length()
    return IterLayout(n_mod, n, 0, tuple(range(1, 1 + n)), tuple(range(1 + n, 2 + 2 * n)), 2 + 2 * n, 3 + 2 * n, n_count)


def shor_iterative_circuit(a: int, n_mod: int, n_count: int):
    """Build the circuit. Returns (GateList, IterLayout, rounds) where rounds describes every round."""
    if not 1 < a < n_mod:
        raise ValueError(f"a must satisfy 1 < a < N (a={a}, N={n_mod})")
    try:
        pow(a, -1, n_mod)
    except ValueError:
        raise ValueError(f"a={a} is not invertible mod {n_mod}; the factors are already known") from None
    layout = iterative_layout(n_mod, n_count)
    gl = GateList(layout.total, n_count)
    gl.x(layout.x[0])                                            # the work register starts as |1>
    rounds = []
    for r in range(n_count):
        exponent = n_count - 1 - r
        multiplier = pow(a, 2 ** exponent, n_mod)                # constant a^(2^m) mod N, given to the algorithm
        start = len(gl)
        gl.h(layout.control)
        if multiplier != 1:                                      # multiplying by 1 changes nothing
            controlled_mult_inplace(gl, layout.control, list(layout.x), list(layout.b), layout.flag, multiplier, n_mod)
        for j in range(r):                                       # feed-forward: undo the bits already measured
            gl.cphase_if(j, layout.control, -2 * math.pi / 2 ** (r - j + 1))
        gl.h(layout.control)
        gl.measure(layout.control, r)
        if r < n_count - 1:
            gl.reset(layout.control)
        rounds.append({"round": r, "exponent": exponent, "multiplier": multiplier, "gates": len(gl) - start})
    return gl, layout, rounds


def describe_circuit(gl: GateList, layout: IterLayout, a: int, rounds: list) -> str:
    """Text description of the circuit structure (a full gate listing would be tens of thousands of lines)."""
    lines = [f"Shor order finding, N = {layout.n_mod}, a = {a}, {layout.n_count} rounds, iterative phase estimation",
             f"qubits {layout.total} = 2n + 3 (n = {layout.n}); classical bits {layout.n_count}",
             f"registers: control q{layout.control} | x q{layout.x[0]}..q{layout.x[-1]} | b q{layout.b[0]}..q{layout.b[-1]} "
             f"(accumulator, one overflow qubit) | flag q{layout.flag}",
             f"construction: {CONSTRUCTION}", "", "start: X on x[0]  (work register = 1)"]
    for info in rounds:
        r = info["round"]
        correction = ", ".join(f"-2pi/{2 ** (r - j + 1)} if c{j}" for j in range(r)) or "none"
        multiplier = ("controlled x" + str(info["multiplier"]) + f" mod {layout.n_mod} (Beauregard arithmetic)"
                      if info["multiplier"] != 1 else "no multiplier (a^(2^m) = 1 mod N)")
        lines.append(f"round {r}: H q0 | {multiplier} | phase correction: {correction} | H q0 | measure q0 -> c{r}"
                     f"{' | reset q0' if r < layout.n_count - 1 else ''}   [{info['gates']} gates]")
    lines += ["", f"total gates before transpilation: {len(gl)}", f"gate counts: {gl.count_ops()}"]
    return "\n".join(lines)
