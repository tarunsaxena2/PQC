"""stego_analyzer/estimate.py - labelled estimates for sizes that are too big to attack (plan v3 section 10A, step 6).

Nothing here breaks anything. For a Shor-class key it gives the logical-qubit counts that formulas give and shows published
resource figures for scale, all labelled ESTIMATE. It never gives a time to break a key.

    estimate_for_modulus(n_mod)    n_mod is a modulus above the toy limit (at or below it the Shor stage is used instead)
    estimate_shor(n_bits)          the same for a size in bits
    estimate_grover(key_bits)      effective security of a symmetric key or hash under Grover

The published figures were read from the arXiv abstracts on 31 October 2026 and must be checked again before they are quoted
in a report. They are for 2048-bit RSA only; for other sizes they are shown for scale, not as a figure for that size.
"""
from __future__ import annotations

import math

from src import q4_metrics
from src import risk_score as rs
from stego_analyzer.quantum_stage import MAX_TOY_N

LABEL = "ESTIMATE: not a measurement and not an attack. No time to break a key is given."
PUBLISHED = [
    {"source": "Gidney and Ekera, Quantum 5, 433 (2021), arXiv:1905.09749",
     "figure": "RSA-2048: about 20 million noisy physical qubits, under the physical assumptions stated in that paper",
     "physical_qubits": 20_000_000, "applies_to_bits": 2048,
     "logical_formula": "3n + 0.002 n lg n logical qubits (abstract circuit model, without error-correction overhead)",
     "retrieved": "2026-10-31", "verify_before_quoting": True},
    {"source": "Gidney, arXiv:2505.15917 (2025)",
     "figure": "RSA-2048: fewer than one million noisy physical qubits, under the assumptions stated in that paper",
     "physical_qubits_below": 1_000_000, "applies_to_bits": 2048,
     "retrieved": "2026-10-31", "verify_before_quoting": True},
]


def logical_qubits_beauregard(n_bits: int) -> int:
    """2n + 3 logical qubits: Beauregard's circuit, the one built in Q2 (toy sizes only here)."""
    return rs.logical_qubits(n_bits)


def logical_qubits_gidney_ekera(n_bits: int) -> int:
    """3n + 0.002 n lg n logical qubits (Gidney and Ekera 2021, abstract circuit model), rounded."""
    return round(3 * n_bits + 0.002 * n_bits * math.log2(n_bits))


def toy_measurements(metrics_path=None) -> list:
    """Q4 numbers measured at toy size (one controlled multiplication, compiled), if the metrics file exists."""
    records = q4_metrics.load_metrics(metrics_path or q4_metrics.METRICS_PATH)
    return [{"n": r["problem"]["n"], "N": r["problem"]["N"], "qubits": r["before"]["qubits"], "cx_per_round": r["after"]["cx"],
             "depth_per_round": r["after"]["depth"], "cx_total_estimate": r["estimate"]["cx_total"],
             "label": "measured at toy size (compiled circuit, no extrapolation)"} for r in sorted(records, key=lambda r: r["problem"]["n"])]


def estimate_shor(n_bits: int, metrics_path=None) -> dict:
    """Labelled estimate for breaking an n-bit RSA/DH-class key with Shor's algorithm."""
    if n_bits < 4:
        raise ValueError("n_bits must be at least 4")
    published = [dict(p, scale_note=("for this size" if p["applies_to_bits"] == n_bits else
                                     f"published for {p['applies_to_bits']}-bit RSA, shown for scale only, not a figure for {n_bits} bits"))
                 for p in PUBLISHED]
    return {"state": "vulnerable_estimate", "label": LABEL, "modulus_bits": n_bits,
            "logical_qubits_beauregard": logical_qubits_beauregard(n_bits),
            "logical_qubits_gidney_ekera": logical_qubits_gidney_ekera(n_bits),
            "f1": rs.f1("shor"), "f2": rs.f2(n_bits), "toy_measurements": toy_measurements(metrics_path), "published": published,
            "limits": ["Simulator runs exist only at toy size (N up to 35).",
                       "The qubit formulas are estimates; physical qubits are far larger than logical ones.",
                       "No time to break a key is given and none should be quoted from this tool."]}


def estimate_for_modulus(n_mod: int, metrics_path=None) -> dict:
    """Estimate for a modulus. A toy modulus is not estimated: it is attacked by the Shor stage."""
    if n_mod < 4:
        raise ValueError("n_mod must be at least 4")
    if n_mod <= MAX_TOY_N:
        return {"state": "toy_use_shor_stage", "label": "toy size: run the Shor stage (stego_analyzer/quantum_stage.py), not an estimate",
                "modulus": n_mod}
    return estimate_shor(n_mod.bit_length(), metrics_path)


def estimate_grover(key_bits: int) -> dict:
    """Grover halves the effective key length; it is not a break at real sizes."""
    if key_bits < 2:
        raise ValueError("key_bits must be at least 2")
    effective = rs.grover_effective_bits(key_bits)
    return {"state": "weakened_estimate", "label": LABEL, "key_bits": key_bits, "effective_bits": effective,
            "f1": rs.f1("grover", effective),
            "note": "Grover is a quadratic speed-up: the effective security is about half the key length. At 256 bits about 128 remain."}
