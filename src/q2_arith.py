"""q2_arith.py - gate-level modular arithmetic for Shor's algorithm (Q2, Beauregard 2003).

Everything is made of quantum gates (H, X, CX, SWAP, CSWAP and controlled-phase gates) and written into a
GateList. Nothing here looks up an answer: the adders add, the multiplier multiplies, the exponentiation
exponentiates, for any N. Classical code only chooses the constants the algorithm is given: a * 2^i mod N,
a^(2^k) mod N and the modular inverse of a (pre-processing, as in Beauregard's circuit).

Building blocks (qubit lists are least significant bit first):

    qft, iqft                         quantum Fourier transform without the final swaps
    phi_add(gl, b, a, controls, sign) add the constant a to a register that is in Fourier space (Draper)
    add_const(gl, b, a)               QFT adder: b -> (b + a) mod 2^len(b)
    modular_add_const(...)            modular adder: b -> (b + a) mod N, optionally controlled
    cmult_add(...)                    controlled multiply-add: b -> (b + a x) mod N
    controlled_mult_inplace(...)      controlled U_a: x -> (a x) mod N, helper registers returned to 0
    modexp_circuit(a, N, n_exp)       |e> |1> -> |e> |a^e mod N>

Register sizes for modulus N with n = bit_length(N): x has n qubits, b has n + 1 qubits (one overflow
qubit), plus one flag qubit. Ancillas must start at 0 and are returned to 0.
Conditions for the modular adder: 0 <= a < N and 0 <= b < N.

Honest label for reports: "gate-level modular arithmetic (Beauregard), simulated at toy size".
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from .gatelist import GateList


# ----------------------------------------------------------------------------- QFT and the Draper adder
def qft(gl: GateList, qubits: list) -> None:
    """Quantum Fourier transform (no swaps): leaves qubit j holding the phase 2 pi b / 2^(j+1)."""
    for j in reversed(range(len(qubits))):
        gl.h(qubits[j])
        for k in reversed(range(j)):
            gl.cp(qubits[k], qubits[j], math.pi / 2 ** (j - k))


def iqft(gl: GateList, qubits: list) -> None:
    """Inverse of qft()."""
    sub = GateList(gl.n)
    qft(sub, qubits)
    gl.extend(sub.inverse())


def phi_add(gl: GateList, b: list, a: int, controls: tuple = (), sign: int = 1) -> None:
    """Add (sign = 1) or subtract (sign = -1) the constant a from a register that is already in Fourier space."""
    for j, qubit in enumerate(b):
        angle = sign * 2 * math.pi * (a % 2 ** (j + 1)) / 2 ** (j + 1)
        if angle != 0:
            gl.phase(controls, qubit, angle)


def add_const(gl: GateList, b: list, a: int) -> None:
    """QFT adder: b -> (b + a) mod 2^len(b)."""
    qft(gl, b)
    phi_add(gl, b, a)
    iqft(gl, b)


# ----------------------------------------------------------------------------- modular adder
def _modadd_fourier(gl: GateList, controls: tuple, b: list, flag: int, a: int, n_mod: int) -> None:
    """Beauregard's modular adder with b in Fourier space at the start and at the end."""
    msb = b[-1]
    phi_add(gl, b, a, controls)
    phi_add(gl, b, n_mod, (), -1)
    iqft(gl, b)
    gl.cx(msb, flag)                           # flag = 1 if b + a < N was negative after subtracting N
    qft(gl, b)
    phi_add(gl, b, n_mod, (flag,))             # add N back only if the flag is set
    phi_add(gl, b, a, controls, -1)
    iqft(gl, b)
    gl.x(msb)
    gl.cx(msb, flag)                           # uncompute the flag
    gl.x(msb)
    qft(gl, b)
    phi_add(gl, b, a, controls)


def modular_add_const(gl: GateList, controls: tuple, b: list, flag: int, a: int, n_mod: int) -> None:
    """Modular adder, basis in and basis out: b -> (b + a) mod N when all controls are 1 (flag must be 0)."""
    _check_modulus(n_mod, len(b) - 1)
    if not 0 <= a < n_mod:
        raise ValueError(f"the constant must satisfy 0 <= a < N (a={a}, N={n_mod})")
    qft(gl, b)
    _modadd_fourier(gl, tuple(controls), b, flag, a, n_mod)
    iqft(gl, b)


# ----------------------------------------------------------------------------- multiplier
def cmult_add(gl: GateList, control: int, x: list, b: list, flag: int, a: int, n_mod: int) -> None:
    """Controlled multiply-add: b -> (b + a x) mod N when control = 1 (x unchanged, flag back to 0)."""
    _check_modulus(n_mod, len(x))
    qft(gl, b)
    for i, xi in enumerate(x):
        constant = (a * pow(2, i, n_mod)) % n_mod            # classical constant a 2^i mod N
        _modadd_fourier(gl, (control, xi), b, flag, constant, n_mod)
    iqft(gl, b)


def controlled_mult_inplace(gl: GateList, control: int, x: list, b: list, flag: int, a: int, n_mod: int) -> None:
    """Controlled U_a: x -> (a x) mod N when control = 1. b and flag must be 0 and are returned to 0.

    Needs a to be invertible mod N (its inverse is the classical constant that uncomputes b).
    """
    _check_modulus(n_mod, len(x))
    try:
        inverse = pow(a, -1, n_mod)
    except ValueError:
        raise ValueError(f"a={a} is not invertible mod {n_mod}") from None
    cmult_add(gl, control, x, b, flag, a, n_mod)             # b = a x mod N
    for xi, bi in zip(x, b[:len(x)]):
        gl.cswap(control, xi, bi)                            # x = a x, b = old x
    undo = GateList(gl.n)
    cmult_add(undo, control, x, b, flag, inverse, n_mod)
    gl.extend(undo.inverse())                                # b = old x - a^-1 (a x) = 0


# ----------------------------------------------------------------------------- exponentiation
@dataclass(frozen=True)
class ModExpLayout:
    """Qubit positions of modexp_circuit()."""
    n_mod: int
    n: int
    exponent: tuple
    x: tuple
    b: tuple
    flag: int
    total: int


def modexp_layout(n_mod: int, n_exp: int) -> ModExpLayout:
    n = n_mod.bit_length()
    exponent = tuple(range(n_exp))
    x = tuple(range(n_exp, n_exp + n))
    b = tuple(range(n_exp + n, n_exp + 2 * n + 1))
    return ModExpLayout(n_mod, n, exponent, x, b, n_exp + 2 * n + 1, n_exp + 2 * n + 2)


def modexp_circuit(a: int, n_mod: int, n_exp: int):
    """|e> |1>|0>|0> -> |e> |a^e mod N>|0>|0> for an exponent register of n_exp qubits.

    Returns (GateList, ModExpLayout). The work register x is set to 1 by the circuit itself.
    """
    _check_modulus(n_mod, n_mod.bit_length())
    layout = modexp_layout(n_mod, n_exp)
    gl = GateList(layout.total)
    gl.x(layout.x[0])
    for k, control in enumerate(layout.exponent):
        controlled_mult_inplace(gl, control, list(layout.x), list(layout.b), layout.flag,
                                pow(a, 2 ** k, n_mod), n_mod)
    return gl, layout


def _check_modulus(n_mod: int, n_bits: int) -> None:
    if n_mod < 3 or n_mod.bit_length() > n_bits or n_mod >= 2 ** n_bits:
        raise ValueError(f"N={n_mod} does not fit a register of {n_bits} qubits")
