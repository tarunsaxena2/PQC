"""q3_circuit.py - Grover's search for the key of the toy cipher (Q3). Builder only: no running, no theory, no search.

Registers (16 qubits): key q0..q7 | state 1 q8..q11 | state 2 q12..q15.

Phase oracle for the two known pairs (p1, c1), (p2, c2), made only of reversible gates:
    1  compute E_k(p1) into state 1 and E_k(p2) into state 2:   load p, xor ka, S-box, xor kb, S-box, xor ka
    2  flip the state bits where the known ciphertext bit is 0, so that "state = c" means "all ones"
    3  multi-controlled Z over the 8 state qubits: the phase flips only if BOTH ciphertexts match
    4  undo steps 2 and 1 (the whole oracle returns the state registers to 0)
Diffusion: H, X, multi-controlled Z, X, H on the 8 key qubits.

The S-box becomes reversible gates by transformation-based synthesis (Miller, Maslov, Dueck 2003) from its truth table.
Nothing in this module knows a key or searches for one: the answer is in the pairs only through the cipher gates.
Honest label: "Grover on a toy cipher, gate-built oracle, Aer simulator, toy size".
"""
from __future__ import annotations

import math

from .gatelist import GateList
from .q3_cipher import BLOCK_BITS, KEY_BITS, SBOX

KEY = tuple(range(KEY_BITS))
STATE = (tuple(range(8, 12)), tuple(range(12, 16)))
TOTAL_QUBITS = 16


def sbox_gates(table) -> list:
    """Reversible synthesis of a permutation of 0..2^n - 1: a list of (control qubits, target qubit) NOT gates.

    The list is in circuit order (first gate first), for qubits 0..n-1 of the register the S-box acts on.
    """
    n = (len(table) - 1).bit_length()
    current = list(table)
    applied = []                                              # gates applied to the OUTPUT side, in order

    def apply(controls_mask: int, target: int):
        applied.append((controls_mask, target))
        for x in range(len(current)):
            if current[x] & controls_mask == controls_mask:
                current[x] ^= 1 << target

    for i in range(len(current)):
        value = current[i]
        if value == i:
            continue
        for b in range(n):                                    # set the bits that are 1 in i but 0 in the output
            if (i >> b) & 1 and not (current[i] >> b) & 1:
                apply(current[i], b)
        for b in range(n):                                    # clear the bits that are 1 in the output but 0 in i
            if (current[i] >> b) & 1 and not (i >> b) & 1:
                apply(i, b)
    # gates were applied after f until the table became the identity: f = g1 g2 ... gm, circuit order is reversed
    return [(tuple(q for q in range(n) if mask >> q & 1), target) for mask, target in reversed(applied)]


_SBOX_GATES = sbox_gates(SBOX)


def _apply_sbox(gl: GateList, qubits) -> None:
    for controls, target in _SBOX_GATES:
        gl.mcx([qubits[c] for c in controls], qubits[target])


def cipher_into(gl: GateList, state, plaintext: int) -> None:
    """Compute E_k(plaintext) into the register `state` (which must be 0). The key is the key register."""
    for i in range(BLOCK_BITS):
        if (plaintext >> i) & 1:
            gl.x(state[i])
    for i in range(BLOCK_BITS):
        gl.cx(KEY[i], state[i])                               # xor ka
    _apply_sbox(gl, state)
    for i in range(BLOCK_BITS):
        gl.cx(KEY[BLOCK_BITS + i], state[i])                  # xor kb
    _apply_sbox(gl, state)
    for i in range(BLOCK_BITS):
        gl.cx(KEY[i], state[i])                               # xor ka


def _multi_controlled_z(gl: GateList, qubits) -> None:
    gl.mcp(tuple(qubits[:-1]), qubits[-1], math.pi)


def build_oracle(pairs) -> GateList:
    """Phase oracle: flips the sign of every key that maps both known plaintexts to the known ciphertexts."""
    if len(pairs) != 2:
        raise ValueError("this oracle is built for two known plaintext pairs")
    compute = GateList(TOTAL_QUBITS)
    for state, (plaintext, _) in zip(STATE, pairs):
        cipher_into(compute, state, plaintext)
    gl = GateList(TOTAL_QUBITS)
    gl.extend(compute)
    flips = [state[i] for state, (_, ciphertext) in zip(STATE, pairs) for i in range(BLOCK_BITS) if not (ciphertext >> i) & 1]
    for q in flips:
        gl.x(q)
    _multi_controlled_z(gl, [q for state in STATE for q in state])
    for q in flips:
        gl.x(q)
    gl.extend(compute.inverse())
    return gl


def build_diffusion() -> GateList:
    """Grover diffusion operator on the key register."""
    gl = GateList(TOTAL_QUBITS)
    for q in KEY:
        gl.h(q)
    for q in KEY:
        gl.x(q)
    _multi_controlled_z(gl, KEY)
    for q in KEY:
        gl.x(q)
    for q in KEY:
        gl.h(q)
    return gl


def build_grover(pairs, iterations: int) -> GateList:
    """H on the key register, then `iterations` times (oracle, diffusion)."""
    if iterations < 0:
        raise ValueError("iterations must not be negative")
    gl = GateList(TOTAL_QUBITS)
    for q in KEY:
        gl.h(q)
    oracle, diffusion = build_oracle(pairs), build_diffusion()
    for _ in range(iterations):
        gl.extend(oracle)
        gl.extend(diffusion)
    return gl
