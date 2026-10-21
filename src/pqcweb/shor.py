"""Shor's demo and qubit calculator logic for the website (no Streamlit here).

The demo needs Qiskit; it is imported only when a run is requested, so pages
and the cold start stay light. If Qiskit is missing, the saved results from
data/demo_results.json are shown instead.
"""
import json
import os
from collections import Counter

import cbom as cbom_mod
import risk as risk_mod

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SAVED = os.path.join(ROOT, "data", "demo_results.json")

COMMON_SIZES = [("RSA-1024", 1024), ("RSA-2048", 2048), ("RSA-3072", 3072), ("RSA-4096", 4096)]


def logical_qubits(modulus_bits):
    """Logical qubits for Shor's on an n-bit modulus (2n + 3, no error correction)."""
    return cbom_mod.shor_logical_qubits(int(modulus_bits))


SHOR_PRIMITIVES = ("RSA", "DH", "DSA", "ECC")


def finding_label(m):
    """Label of a finding in the qubit calculator, or None when Shor's algorithm does not apply to it."""
    if m.get("canonical_primitive") not in SHOR_PRIMITIVES:
        return None
    bits, assumed = risk_mod.key_bits(m)
    if not bits:
        return None
    return "%s:%s  %s %d bits%s" % (m["file"], m["line"], m["primitive"], bits, " (assumed)" if assumed else "")


def finding_sizes(mapped):
    """{label: {primitive, bits, assumed, finding}} for every finding the qubit calculator can use."""
    out = {}
    for m in mapped:
        label = finding_label(m)
        if label:
            bits, assumed = risk_mod.key_bits(m)
            out[label] = {"primitive": m["canonical_primitive"], "bits": bits, "assumed": assumed, "finding": m}
    return out


def qubits_for(primitive, bits):
    """Logical qubits for breaking `primitive` at `bits`: 2n + 3 for RSA / DH / DSA, the elliptic-curve estimate
    9n + 2*ceil(log2 n) + 10 for ECC (the same numbers as the risk score)."""
    return risk_mod.shor_qubits(primitive, int(bits))


def load_saved(path=SAVED):
    """Saved simulator runs as a list of dicts (empty if the file is missing)."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh).get("cases", [])
    except (OSError, ValueError):
        return []


def success_rate(case):
    return case["successes"] / case["runs"] if case.get("runs") else 0.0


def qiskit_available():
    try:
        import qiskit_aer  # noqa: F401
        import qiskit  # noqa: F401
        return True
    except ImportError:
        return False


def run_demo(n, shots):
    """Run Shor's order-finding on the simulator for N = 15 or 21.

    Returns {"n", "shots", "successes", "factors", "counts"}. Raises ImportError
    if Qiskit is missing and ValueError for an unsupported N.
    """
    if n not in (15, 21):
        raise ValueError("The demo supports N = 15 and N = 21 only")
    import shors_demo as sd
    if n == 15:
        bits = sd.run_shor_attempts(shots)
        decode = lambda b: sd.factors_from_bitstring(b)
    else:
        bits = sd.run_shor_attempts_n21(shots)
        decode = lambda b: sd.factors_from_bitstring(b, sd.A21, sd.N21, sd.N_COUNT21)
    factors = Counter(decode(b) for b in bits)
    ok = sum(c for f, c in factors.items() if f is not None)
    found = sorted((f for f in factors if f is not None), key=lambda f: -factors[f])
    return {"n": n, "shots": len(bits), "successes": ok,
            "factors": found[0] if found else None, "counts": dict(Counter(bits))}
