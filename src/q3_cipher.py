"""q3_cipher.py - the toy block cipher of Q3 and its classical helpers (instance generation and theory).

Cipher (4-bit block, 8-bit key = ka | kb << 4):   E_k(p) = S( S(p xor ka) xor kb ) xor ka
S is the PRESENT 4-bit S-box. It is a toy, not AES: real sizes are covered by published estimates.

This module is the CLASSICAL side. The circuit builder (src/q3_circuit.py) uses only the S-box table from here. It never
calls encrypt(), solutions() or make_instance(): those make the test instance and the theory curve, after which the
oracle is built from the two known plaintext pairs alone (plan v3 rules 3 and 8).
"""
from __future__ import annotations

import math

SBOX = (0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2)
KEY_BITS = 8
BLOCK_BITS = 4
KEY_SPACE = 2 ** KEY_BITS


def encrypt(key: int, plaintext: int) -> int:
    """Forward encryption with a known key (for making test pairs only)."""
    ka, kb = key & 0xF, key >> 4
    return SBOX[SBOX[plaintext ^ ka] ^ kb] ^ ka


def solutions(pairs) -> list:
    """All keys consistent with the plaintext/ciphertext pairs (brute force: theory side, never used by the oracle)."""
    return [k for k in range(KEY_SPACE) if all(encrypt(k, p) == c for p, c in pairs)]


def make_instance(secret_key: int) -> dict:
    """Two known plaintext pairs for a secret key, chosen to leave as few consistent keys as possible.

    Returns {"secret", "pairs": [[p1, c1], [p2, c2]], "solutions": [...]}. The secret is used here only to make the pairs.
    """
    if not 0 <= secret_key < KEY_SPACE:
        raise ValueError("the key must fit in 8 bits")
    best = None
    for p1 in range(2 ** BLOCK_BITS):
        for p2 in range(p1 + 1, 2 ** BLOCK_BITS):
            pairs = [[p1, encrypt(secret_key, p1)], [p2, encrypt(secret_key, p2)]]
            found = solutions(pairs)
            if best is None or len(found) < len(best["solutions"]):
                best = {"secret": secret_key, "pairs": pairs, "solutions": found}
    return best


def optimal_iterations(n_solutions: int, space: int = KEY_SPACE) -> int:
    """Grover iterations that maximise the success probability: floor(pi / (4 theta)), sin(theta) = sqrt(M / N)."""
    theta = math.asin(math.sqrt(n_solutions / space))
    return int(math.pi / (4 * theta))


def theory_success(n_solutions: int, iterations: int, space: int = KEY_SPACE) -> float:
    """Probability of measuring a solution after k iterations: sin^2((2k + 1) theta)."""
    theta = math.asin(math.sqrt(n_solutions / space))
    return math.sin((2 * iterations + 1) * theta) ** 2


def theory_distribution(solution_keys, iterations: int, space: int = KEY_SPACE) -> dict:
    """Ideal probability of every key after k iterations: equal share among solutions, equal share among the others."""
    solution_keys = set(solution_keys)
    m = len(solution_keys)
    p_solutions = theory_success(m, iterations, space)
    return {key: (p_solutions / m if key in solution_keys else (1 - p_solutions) / (space - m)) for key in range(space)}
