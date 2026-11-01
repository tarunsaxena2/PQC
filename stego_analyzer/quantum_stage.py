"""stego_analyzer/quantum_stage.py - the Stego Analyzer's Shor stage (plan v3 section 10A, step 6).

Given a toy-size RSA public key (n, e) and a ciphertext read from an image, this stage runs the real gate-level Shor circuit
(src/q2_shor.py, Q2) on the Aer simulator, takes the factors ONLY from the measured counts, then finishes the attack with
ordinary modular arithmetic: private exponent, plaintext.

    from stego_analyzer.quantum_stage import attack_toy_rsa
    result = attack_toy_rsa(n, e, ciphertext, save_to=runs_path)

It never factors n classically, and the static guard (rule 8) checks this file: no gcd, no factoring or order-finding helper,
no import of the classical post-processing module. Choosing a base `a` is done by trying small numbers and letting the circuit
builder reject the ones that are not invertible mod n (that is not factoring). Sizes above the toy limit are not attacked:
the state "not_toy" tells the caller to use stego_analyzer/estimate.py instead.

States (plan v3 'Result states the analyzer may return'):
    broken_toy       a real Shor run measured a period, n was factored, the message was decrypted (evidence record saved)
    toy_no_factors   Shor ran on the allowed bases and none gave factors
    factored_only    factors were measured but the private key or the plaintext could not be made (e.g. e not invertible)
    not_toy          n is larger than the toy limit; nothing was run
    invalid_input    the inputs are not a toy RSA instance
Every quantum result carries the label 'Aer simulator, toy size'.
"""
from __future__ import annotations

from src import q2_shor

LABEL = "Aer simulator, toy size"
MAX_TOY_N = q2_shor.MAX_TOY_N
BROKEN, NO_FACTORS, FACTORED_ONLY, NOT_TOY, INVALID = "broken_toy", "toy_no_factors", "factored_only", "not_toy", "invalid_input"
CONTEXT = "stego_analyzer"


def is_toy(n: int) -> bool:
    """True when n is small enough for the gate-level Shor circuit of Q2."""
    return 4 <= n <= MAX_TOY_N


def _result(state: str, n, e, ciphertext, **extra) -> dict:
    return {"state": state, "label": LABEL, "n": n, "e": e, "ciphertext": ciphertext, "factors": None, "private_exponent": None,
            "plaintext": None, "attempts": [], "evidence_ids": [], "note": "", **extra}


def attack_toy_rsa(n: int, e: int, ciphertext: int, *, shots: int | None = None, max_bases: int = 3,
                   save_to=None, root=None) -> dict:
    """Break a toy RSA instance with the Q2 Shor circuit. Returns a dict with the state and everything measured.

    save_to: path of the evidence file (data/quantum_runs.json); every Aer run is then saved as a record. root: repository
    root for the circuit-description files (default: the repository).
    """
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (n, e, ciphertext)) or n < 4 or e < 2 or not 0 <= ciphertext < n:
        return _result(INVALID, n, e, ciphertext, note="n, e and the ciphertext must be integers with n >= 4, e >= 2, 0 <= ciphertext < n")
    if not is_toy(n):
        return _result(NOT_TOY, n, e, ciphertext, note=f"n = {n} is above the toy limit {MAX_TOY_N}; use the estimate branch, nothing was run")

    out = _result(NO_FACTORS, n, e, ciphertext)
    tried = 0
    for a in range(2, n):                                         # small bases; the builder rejects the ones that are not invertible
        if tried >= max_bases:
            break
        try:
            record, description = q2_shor.run_q2(n, a, shots, None, context=CONTEXT)
        except ValueError as error:
            if "not invertible" in str(error):
                continue
            raise
        tried += 1
        if save_to is not None:
            kwargs = {} if root is None else {"root": root}
            q2_shor.save_run(record, description, save_to, **kwargs)
        found = record["result"]["factors_found"]
        out["attempts"].append({"a": a, "success_rate": record["result"]["success_rate"],
                                "theory_success_rate": record["result"]["theory_success_rate"],
                                "factors_found": [item["factors"] for item in found], "record_id": record["id"]})
        out["evidence_ids"].append(record["id"])
        if not found:
            continue
        p, q = max(found, key=lambda item: item["shots"])["factors"]    # the pair measured most often
        if p * q != n:
            continue                                                  # a measured result that does not multiply to n is not used
        out["factors"] = [p, q]
        try:
            d = pow(e, -1, (p - 1) * (q - 1))                         # private exponent from the measured factors
        except ValueError:
            out.update(state=FACTORED_ONLY, note="the factors were measured, but e is not invertible mod (p-1)(q-1)")
            return out
        m = pow(ciphertext, d, n)
        if pow(m, e, n) != ciphertext:
            out.update(state=FACTORED_ONLY, note="the factors were measured, but the recovered message does not re-encrypt to the ciphertext")
            return out
        out.update(state=BROKEN, private_exponent=d, plaintext=m,
                   note="a real Shor circuit measured the period; factors, key and plaintext follow from the measurement")
        return out
    out["note"] = "Shor ran on the allowed bases and none gave factors" if tried else "no usable base was found"
    return out
