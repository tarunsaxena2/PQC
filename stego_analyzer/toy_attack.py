"""toy_attack.py - the quantum step of the analyzer, toy size only (Week 4).

One Shor route for the whole project: stego_analyzer/quantum_stage.py, the gate-level Q2 circuit on the Aer simulator. For a payload
encrypted with a TOY RSA key (N up to MAX_TOY_N) the modulus N comes from the public key, the circuit measures a period, and the
factors come only from the measured counts. This module only adapts that stage to the analyzer's blocks: it runs Shor once on the
first block (every block shares the same N, so one run gives the private exponent for all of them) and then decrypts every block
with ordinary modular arithmetic. Nothing here factors classically: it imports no factoring routine.

The toy payload layout is the one extras/stego_attack_toy.py writes: every character is split into two base-N digits (each below N),
each digit is RSA-encrypted, and the blocks are fixed-width hex.

Evidence records: by default nothing is written. data/quantum_runs.json is the project's evidence file and the evidence gate fails
on a record made from a dirty git tree; pass save=True only from a clean tree and with the owner's agreement.
"""
from __future__ import annotations

import os

from stego_analyzer import quantum_stage

MAX_TOY_N = quantum_stage.MAX_TOY_N
MAX_BASES = 3                                  # Q2 tries at most this many bases (about 20 s for N = 15, about a minute for N = 21 each)
LABEL = "real Shor circuit on the Aer simulator, toy size"
RUNS_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "quantum_runs.json")


def is_toy(n: int) -> bool:
    return quantum_stage.is_toy(n)


def break_with_shor(n: int, e: int, blocks: list, attempts: int = MAX_BASES, shots: int | None = None, save: bool = False) -> dict:
    """Run Shor on toy N from the first block and decrypt every block with the key it gives.

    Returns p, q, d, text (None if the blocks are not in the toy character layout), attempts used, record ids and saved.
    Raises ValueError for a non-toy N or no blocks, and RuntimeError when Shor gave no usable factors.
    """
    if not is_toy(n):
        raise ValueError(f"toy size only: N must be between 4 and {MAX_TOY_N}")
    if not blocks:
        raise ValueError("there are no blocks to decrypt")
    result = quantum_stage.attack_toy_rsa(n, e, blocks[0], shots=shots, max_bases=max(1, min(int(attempts), MAX_BASES)),
                                          save_to=RUNS_PATH if save else None)
    if result["state"] != quantum_stage.BROKEN:
        raise RuntimeError(result.get("note") or f"Shor stage ended in state {result['state']}")
    p, q = result["factors"]
    dec = decrypt_toy_blocks(blocks, e, n, p, q)
    return {"p": p, "q": q, "d": dec["d"], "text": dec["text"], "attempts": len(result["attempts"]),
            "record_ids": result["evidence_ids"], "saved": bool(save)}


def decrypt_toy_blocks(blocks: list, e: int, n: int, p: int, q: int) -> dict:
    """Rebuild d from the factors and decrypt. Returns d and, if the layout is the toy one, the text."""
    d = pow(e, -1, (p - 1) * (q - 1))
    plain = [pow(c, d, n) for c in blocks]
    text = None
    if len(plain) % 2 == 0 and all(x < n for x in plain):
        try:
            candidate = "".join(chr(plain[i] * n + plain[i + 1]) for i in range(0, len(plain), 2))
            if candidate.isprintable():
                text = candidate
        except (ValueError, OverflowError):
            text = None
    return {"d": d, "text": text}
