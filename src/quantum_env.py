"""Quantum environment policy (Q13): one place for seeds, versions and the simulator run.

Rules
-----
1. Every quantum run goes through run_circuit(), so every run has a seed and a version record.
2. One master seed. Each experiment gets its own seed derived from a text label, so two
   experiments are independent but each one can be repeated exactly.
3. The same seed gives the same counts only with the same qiskit and qiskit-aer versions.
   The versions are pinned in requirements.txt and stored with every run.
4. Backend is always the Aer simulator at toy size. The label is stored with every run.
"""
from __future__ import annotations

import hashlib
import platform
import time

MASTER_SEED = 20261023
RUN_LABEL = "Aer simulator, toy size"


def derive_seed(label: str, master: int = MASTER_SEED) -> int:
    """Return a stable 31-bit seed for an experiment label (same inputs, same seed)."""
    digest = hashlib.sha256(f"{master}:{label}".encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "big") & 0x7FFFFFFF


def versions() -> dict:
    """Return the Python, qiskit and qiskit-aer versions in use (stored in every evidence record)."""
    import qiskit
    import qiskit_aer

    return {
        "python": platform.python_version(),
        "qiskit": qiskit.__version__,
        "qiskit_aer": qiskit_aer.__version__,
    }


def run_circuit(circuit, shots: int, seed_label: str, *, memory: bool = False,
                master_seed: int = MASTER_SEED) -> dict:
    """Run a circuit on the Aer simulator with a derived seed.

    Returns a dict with counts, shots, seed, seed_simulator, seed_transpiler (both equal to seed), seed_label,
    run_time_seconds (transpile + run), backend, label and versions.
    With memory=True it also returns "memory": one bitstring per shot.
    """
    from qiskit import transpile
    from qiskit_aer import AerSimulator

    seed = derive_seed(seed_label, master_seed)
    simulator = AerSimulator()
    started = time.perf_counter()
    compiled = transpile(circuit, simulator, seed_transpiler=seed)
    result = simulator.run(compiled, shots=shots, seed_simulator=seed, memory=memory).result()
    elapsed = time.perf_counter() - started
    record = {
        "counts": dict(result.get_counts()),
        "shots": shots,
        "seed": seed,
        "seed_simulator": seed,
        "seed_transpiler": seed,
        "run_time_seconds": round(elapsed, 3),
        "seed_label": seed_label,
        "backend": "AerSimulator",
        "label": RUN_LABEL,
        "versions": versions(),
    }
    if memory:
        record["memory"] = list(result.get_memory())
    return record
