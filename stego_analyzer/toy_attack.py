"""toy_attack.py - the analyzer's link to the project's ONE quantum stage, stego_analyzer/quantum_stage.py (Week 4, Day 4).
<<<<<<< HEAD
=======

quantum_stage.attack_toy_rsa(n, e, ciphertext) runs the real gate-level Shor circuit (src/q2_shor.py, Aer simulator) on
ONE ciphertext integer, takes the factors only from the measured counts, and returns the private exponent d. The toy payload
written by extras/stego_attack_toy.py has two blocks per character, so this adapter
    1. attacks with the first block,
    2. decrypts every block with the measured d (ordinary modular arithmetic),
    3. rebuilds the text (every character is two base-N digits).
Nothing here factors a number: the factors come from quantum_stage only. Evidence records are written only when save_to is
given (data/quantum_runs.json belongs to the Q-side evidence).
"""
from __future__ import annotations

from stego_analyzer import quantum_stage
from stego_analyzer.quantum_stage import LABEL, MAX_TOY_N, is_toy  # noqa: F401  (re-exported for the pipeline)


def decode_toy_blocks(plain: list, n: int):
    """Text from decrypted toy digits (two base-n digits per character), or None if the layout does not fit."""
    if len(plain) % 2 or not all(0 <= x < n for x in plain):
        return None
    try:
        text = "".join(chr(plain[i] * n + plain[i + 1]) for i in range(0, len(plain), 2))
    except (ValueError, OverflowError):
        return None
    return text if text.isprintable() else None


def run(n: int, e: int, blocks: list, save_to=None, max_bases: int = 3, shots=None) -> dict:
    """Break a toy RSA payload with the Shor stage. Returns the analyzer's quantum dict (status, factors, d, message, ...)."""
    if not blocks:
        return {"status": "not_applicable", "label": LABEL, "state": quantum_stage.INVALID, "note": "there are no ciphertext blocks"}
    res = quantum_stage.attack_toy_rsa(n, e, blocks[0], shots=shots, max_bases=max_bases, save_to=save_to)
    state = res["state"]
    out = {"status": {quantum_stage.BROKEN: "run", quantum_stage.NOT_TOY: "not_run", quantum_stage.INVALID: "not_applicable"}
           .get(state, "failed"),
           "label": LABEL, "state": state, "factors": res["factors"], "d": res["private_exponent"],
           "attempts": len(res["attempts"]), "record_ids": res["evidence_ids"], "saved": save_to is not None,
           "message": None, "note": res["note"]}
    if state == quantum_stage.BROKEN:
        d = res["private_exponent"]
        out["message"] = decode_toy_blocks([pow(c, d, n) for c in blocks], n)
        if out["message"] is None:
            out["note"] = "N was factored, but the blocks are not in the toy character layout"
    return out
"""toy_attack.py - the quantum step of the analyzer, toy size only (Week 4).
>>>>>>> eb3180ef6dd7c75f51a7d249361440f754e408c9

quantum_stage.attack_toy_rsa(n, e, ciphertext) runs the real gate-level Shor circuit (src/q2_shor.py, Aer simulator) on
ONE ciphertext integer, takes the factors only from the measured counts, and returns the private exponent d. The toy payload
written by extras/stego_attack_toy.py has two blocks per character, so this adapter
    1. attacks with the first block,
    2. decrypts every block with the measured d (ordinary modular arithmetic),
    3. rebuilds the text (every character is two base-N digits).
Nothing here factors a number: the factors come from quantum_stage only. Evidence records are written only when save_to is
given (data/quantum_runs.json belongs to the Q-side evidence).
"""
from __future__ import annotations

from stego_analyzer import quantum_stage
from stego_analyzer.quantum_stage import LABEL, MAX_TOY_N, is_toy  # noqa: F401  (re-exported for the pipeline)


def decode_toy_blocks(plain: list, n: int):
    """Text from decrypted toy digits (two base-n digits per character), or None if the layout does not fit."""
    if len(plain) % 2 or not all(0 <= x < n for x in plain):
        return None
    try:
        text = "".join(chr(plain[i] * n + plain[i + 1]) for i in range(0, len(plain), 2))
    except (ValueError, OverflowError):
        return None
    return text if text.isprintable() else None


def run(n: int, e: int, blocks: list, save_to=None, max_bases: int = 3, shots=None) -> dict:
    """Break a toy RSA payload with the Shor stage. Returns the analyzer's quantum dict (status, factors, d, message, ...)."""
    if not blocks:
        return {"status": "not_applicable", "label": LABEL, "state": quantum_stage.INVALID, "note": "there are no ciphertext blocks"}
    res = quantum_stage.attack_toy_rsa(n, e, blocks[0], shots=shots, max_bases=max_bases, save_to=save_to)
    state = res["state"]
    out = {"status": {quantum_stage.BROKEN: "run", quantum_stage.NOT_TOY: "not_run", quantum_stage.INVALID: "not_applicable"}
           .get(state, "failed"),
           "label": LABEL, "state": state, "factors": res["factors"], "d": res["private_exponent"],
           "attempts": len(res["attempts"]), "record_ids": res["evidence_ids"], "saved": save_to is not None,
           "message": None, "note": res["note"]}
    if state == quantum_stage.BROKEN:
        d = res["private_exponent"]
        out["message"] = decode_toy_blocks([pow(c, d, n) for c in blocks], n)
        if out["message"] is None:
            out["note"] = "N was factored, but the blocks are not in the toy character layout"
    return out
