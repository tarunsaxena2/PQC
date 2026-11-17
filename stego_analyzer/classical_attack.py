"""classical_attack.py - what an ORDINARY computer can do to a SMALL RSA key (opt-in demonstration, not the quantum stage).

The project's finding is that its RSA moduli are far too small: below about 64 bits a modulus falls to a classical attack in
milliseconds, no quantum computer needed. This module shows that on the analyzer's own image: given the public key (e, n) and the
RSA blocks, it factors n with Pollard's rho (Brent's variant, pure Python), rebuilds the private exponent, and reads the message
(the image project's layout: one block per character).

Rules, so the two stages never blur:
  * This is NOT the Shor stage. quantum_stage.py / toy_attack.py never call this module, and for a toy-size modulus (N <= the toy
    limit) this module refuses: those keys are attacked by the real Shor circuit only.
  * Opt-in only (--classical on the command line, a checkbox on the page). Every result carries the label LABEL.
  * Only moduli up to MAX_BITS (64). Above that nothing is attempted: that is where the quantum estimate applies, and a classical
    attack would not finish. A step limit keeps every run short; if it is reached the result says "failed", not "secure".
  * The result is checked: the factors must multiply to n, and every decrypted block must encrypt back to the block it came from.
"""
from __future__ import annotations

import math
import time

from stego_analyzer import owner_mode
from stego_analyzer.quantum_stage import MAX_TOY_N

LABEL = "classical attack on an ordinary computer (not quantum)"
MAX_BITS = 64
MAX_STEPS = 4_000_000
_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97)


def _rho_brent(n: int, max_steps: int):
    """One nontrivial factor of an odd composite n, or None if max_steps is reached."""
    steps = 0
    for c in range(1, 40):
        y, r, q, g, m = 2, 1, 1, 1, 128
        x = ys = y
        while g == 1:
            x = y
            for _ in range(r):
                y = (y * y + c) % n
            k = 0
            while k < r and g == 1:
                ys = y
                for _ in range(min(m, r - k)):
                    y = (y * y + c) % n
                    q = q * abs(x - y) % n
                g = math.gcd(q, n)
                k += m
            steps += r
            r *= 2
            if steps > max_steps:
                return None
        if g == n:
            g = 1
            while g == 1:
                ys = (ys * ys + c) % n
                g = math.gcd(abs(x - ys), n)
        if 1 < g < n:
            return g
    return None


def factor_small(n: int, max_bits: int = MAX_BITS, max_steps: int = MAX_STEPS):
    """(p, q) with p * q == n for a small semiprime n, or None (too large, prime, not a semiprime, or the step limit was reached)."""
    if n < 4 or n.bit_length() > max_bits:
        return None
    for p in _SMALL_PRIMES:
        if n % p == 0:
            q = n // p
            return (p, q) if q > 1 else None
    root = math.isqrt(n)
    if root * root == n:
        return (root, root)
    p = _rho_brent(n, max_steps)
    if p is None:
        return None
    q = n // p
    return (min(p, q), max(p, q)) if p * q == n and p > 1 and q > 1 else None


def attack(n: int, e: int, hex_text: str) -> dict:
    """Attack the RSA blocks in hex_text with the public key (e, n). Returns the analyzer's classical dict."""
    out = {"status": "failed", "label": LABEL, "bits": n.bit_length(), "factors": None, "message": None, "seconds": None, "note": ""}
    if n <= MAX_TOY_N:
        out.update(status="not_attempted", note="toy size: these keys are attacked by the real Shor circuit only, never classically")
        return out
    if n.bit_length() > MAX_BITS:
        out.update(status="not_attempted", note=f"{n.bit_length()} bits is above the {MAX_BITS}-bit limit of this classical demonstration: "
                                                f"nothing was attempted (see the quantum estimate)")
        return out
    start = time.perf_counter()
    factors = factor_small(n)
    out["seconds"] = round(time.perf_counter() - start, 4)
    if factors is None:
        out["note"] = "no factors were found within the step limit (this does not mean the key is safe)"
        return out
    p, q = factors
    try:
        d = pow(e, -1, (p - 1) * (q - 1))
    except ValueError:
        out.update(factors=[p, q], note="n was factored, but e is not invertible mod (p-1)(q-1)")
        return out
    out["factors"] = [p, q]
    read = owner_mode.decrypt_rsa_blocks(hex_text, (d, n))
    if read["status"] != "decrypted":
        out["note"] = f"n was factored, but the blocks did not decrypt to text ({read['note']})"
        return out
    width = ((n.bit_length() + 7) // 8) * 2
    blocks = [int(hex_text[i:i + width], 16) for i in range(0, len(hex_text), width)]
    if [pow(ord(ch), e, n) for ch in read["message"]] != blocks:
        out["note"] = "n was factored, but the message does not encrypt back to the blocks"
        return out
    out.update(status="broken", message=read["message"], note=f"{len(blocks)} blocks decrypted and checked by encrypting them again")
    return out
