"""q2_shor.py - Q2: Shor's order finding with GATE-LEVEL modular arithmetic on Aer (toy size), with an evidence record.

    python -m src.q2_shor --n 15            (a = 7, adds one record to data/quantum_runs.json)
    python -m src.q2_shor --n 15 --no-save  (prints only)

The circuit comes from src/q2_circuit.py. The period and the factors come only from the measured counts.
Week 3 Day 1: N = 15. N = 21 is Day 2 (check the run time first).
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from .evidence import RUNS_PATH, make_record
from .q1_shor import diagram_text, save_run
from .q2_circuit import CONSTRUCTION, build_shor_gate_circuit
from .quantum_env import run_circuit
from .shor_core import (chi_square_pooled, classical_order, factors_from_bitstring, theory_distribution,
                        theory_success_rate)

MAX_TOY_N = 21
DEFAULT_A = {15: 7, 21: 2}
DEFAULT_N_COUNT = {15: 4, 21: 6}
DIAGRAM_DIR = "data/quantum_diagrams"


def run_q2(n: int, a: int | None = None, shots: int = 1024, n_count: int | None = None,
           now: datetime | None = None):
    """Run Q2 once. Returns (evidence record, diagram text); nothing is written."""
    if not 4 <= n <= MAX_TOY_N:
        raise ValueError(f"toy size only: N must be between 4 and {MAX_TOY_N}")
    a = a if a is not None else DEFAULT_A.get(n, 2)
    n_count = n_count or DEFAULT_N_COUNT.get(n, 2 * n.bit_length())
    now = now or datetime.now(timezone.utc)

    circuit = build_shor_gate_circuit(a, n, n_count)
    run = run_circuit(circuit, shots, f"q2_shor_n{n}_a{a}")
    counts = run["counts"]

    found, success_shots = {}, 0
    for bitstring, count in counts.items():
        factors = factors_from_bitstring(bitstring, a, n, n_count)
        if factors:
            success_shots += count
            found[factors] = found.get(factors, 0) + count
    theory = theory_distribution(a, n, n_count)
    result = {
        "true_period": classical_order(a, n),
        "factors_found": [{"factors": list(f), "shots": c} for f, c in sorted(found.items())],
        "factors_multiply_to_n": all(f[0] * f[1] == n for f in found),
        "success_shots": success_shots,
        "success_rate": success_shots / shots,
        "theory_success_rate": theory_success_rate(a, n, n_count),
        "chi_square_vs_theory": chi_square_pooled(counts, theory, shots),
    }
    circuit_info = {"qubits": circuit.num_qubits, "clbits": circuit.num_clbits, "depth": circuit.depth(),
                    "ops": {str(k): int(v) for k, v in circuit.count_ops().items()}, "construction": CONSTRUCTION}
    diagram_path = f"{DIAGRAM_DIR}/q2_shor_n{n}_a{a}_{now:%Y%m%dT%H%M%SZ}.txt"
    record = make_record("q2_shor", {"kind": "shor", "N": n, "a": a, "n_count": n_count}, run, circuit_info,
                         result, diagram_path,
                         notes="Aer simulator, toy size. Gate-level modular arithmetic (Beauregard), no matrix oracle. "
                               "Success = the measured value gives a period from which gcd finds two factors of N.",
                         now=now)
    return record, diagram_text(circuit)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Q2: Shor at gate level on Aer (toy size), with an evidence record")
    parser.add_argument("--n", type=int, default=15, help=f"modulus, toy size (4 to {MAX_TOY_N})")
    parser.add_argument("--a", type=int, default=None)
    parser.add_argument("--shots", type=int, default=1024)
    parser.add_argument("--no-save", action="store_true")
    parser.add_argument("--out", type=Path, default=RUNS_PATH)
    args = parser.parse_args(argv)

    record, diagram = run_q2(args.n, args.a, args.shots)
    res, chi = record["result"], record["result"]["chi_square_vs_theory"]
    print(f"Q2  N = {args.n}, a = {record['problem']['a']}, {record['shots']} shots  ({record['label']})")
    print(f"versions {record['versions']}  code {record['code']}")
    print(f"circuit: {record['circuit']['qubits']} qubits, depth {record['circuit']['depth']}, "
          f"run time {record['run_time_seconds']} s")
    print(f"factors found: {res['factors_found']}  (multiply to N: {res['factors_multiply_to_n']})")
    print(f"success rate {res['success_rate']:.3f}   theory {res['theory_success_rate']:.3f}")
    if chi["chi_square"] is not None:
        print(f"chi-square {chi['chi_square']:.2f}, {chi['dof']} dof, p = {chi['p_value']:.3f}")
    else:
        print("chi-square: impossible outcomes were measured:", chi["impossible_outcome_shots"], "shots")
    if args.no_save:
        print("not saved (--no-save)")
    else:
        print("saved to", save_run(record, diagram, args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
