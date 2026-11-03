"""toy_attack.py - the quantum step of the analyzer, toy size only (Week 4, Day 3).

For a payload encrypted with a TOY RSA key (N up to MAX_TOY_N) the modulus N comes from the public key and is factored
with the real Q1 Shor circuit (src/q1_shor.py, Aer simulator). Nothing here calls classical factoring: this module
does not import any factoring routine, and the factors come only from measured counts of the circuit. The result
is checked (p x q must equal N) before it is used.

The toy payload layout is the one extras/stego_attack_toy.py writes: every character is split into two base-N digits
(each below N), each digit is RSA-encrypted, and the blocks are fixed-width hex.

Evidence records: by default nothing is written. data/quantum_runs.json belongs to the Q1 evidence; pass
save=True only when the owner of that file has agreed.
"""
from __future__ import annotations

from src.q1_shor import MAX_TOY_N

LABEL = "real Shor circuit on the Aer simulator, toy size"


def is_toy(n: int) -> bool:
    return 4 <= n <= MAX_TOY_N


def factor_with_shor(n: int, attempts: int = 8, shots: int = 1024, save: bool = False) -> dict:
    """Factor toy N with the Q1 Shor circuit only. Returns p, q, attempts used, record ids. Raises RuntimeError on failure."""
    if not is_toy(n):
        raise ValueError(f"toy size only: N must be between 4 and {MAX_TOY_N}")
    from src.q1_shor import run_q1, save_run
    ids = []
    for attempt in range(1, attempts + 1):
        record, diagram = run_q1(n, shots=shots)
        if save:
            save_run(record, diagram)
        ids.append(record["id"])
        found = record["result"]["factors_found"]
        if found:
            p, q = sorted(max(found, key=lambda item: item["shots"])["factors"])
            if p * q != n:
                raise RuntimeError(f"Shor result {p} x {q} does not multiply to {n}")
            return {"p": p, "q": q, "attempts": attempt, "record_ids": ids, "saved": bool(save)}
    raise RuntimeError(f"Shor found no factors of {n} in {attempts} attempts")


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
