"""q1_shor.py - Q1: run Shor's order finding on the Aer simulator for a toy N and save an evidence record.

    python -m src.q1_shor --n 15            (a = 7, adds one record to data/quantum_runs.json)
    python -m src.q1_shor --n 21            (a = 2)
    python -m src.q1_shor --n 21 --no-save  (prints only)

Every run writes: one record in data/quantum_runs.json and one text circuit diagram in data/quantum_diagrams/.
Toy size only: N up to MAX_TOY_N. The period and the factors come only from the measured counts.
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from .evidence import ROOT, RUNS_PATH, append_record, make_record, validate_record
from .q1_circuit import CONSTRUCTION, build_shor_circuit, work_qubits
from .quantum_env import run_circuit
from .shor_core import (chi_square_pooled, classical_order, factors_from_bitstring, theory_distribution,
                        theory_success_rate)

MAX_TOY_N = 35
DEFAULT_A = {15: 7, 21: 2, 35: 2}
DEFAULT_N_COUNT = {15: 4, 21: 8, 35: 10}
DIAGRAM_DIR = "data/quantum_diagrams"


def diagram_text(circuit) -> str:
    """Plain-text circuit diagram (no plotting library needed)."""
    return str(circuit.draw(output="text", fold=140))


def run_q1(n: int, a: int | None = None, shots: int = 1024, n_count: int | None = None,
           now: datetime | None = None):
    """Run Q1 once. Returns (evidence record, diagram text); nothing is written."""
    if not 4 <= n <= MAX_TOY_N:
        raise ValueError(f"toy size only: N must be between 4 and {MAX_TOY_N}")
    a = a if a is not None else DEFAULT_A.get(n, 2)
    n_count = n_count or DEFAULT_N_COUNT.get(n, 2 * work_qubits(n))
    now = now or datetime.now(timezone.utc)

    circuit = build_shor_circuit(a, n, n_count)
    run = run_circuit(circuit, shots, f"q1_shor_n{n}_a{a}")
    counts = run["counts"]

    found = {}
    success_shots = 0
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
    diagram_path = f"{DIAGRAM_DIR}/q1_shor_n{n}_a{a}_{now:%Y%m%dT%H%M%SZ}.txt"
    record = make_record("q1_shor", {"kind": "shor", "N": n, "a": a, "n_count": n_count}, run, circuit_info,
                         result, diagram_path,
                         notes="Aer simulator, toy size. Matrix oracle from pow(a, x, N). Success = the measured "
                               "value gives a period from which gcd finds two factors of N.", now=now)
    return record, diagram_text(circuit)


def save_run(record: dict, diagram: str, runs_path: Path = RUNS_PATH, root: Path = ROOT) -> Path:
    """Write the diagram file, then the evidence record (the record is checked before anything is added)."""
    problems = validate_record(record)
    if problems:                                               # check first: no diagram file for a bad record
        raise ValueError("invalid evidence record: " + "; ".join(problems))
    target = root / record["circuit_diagram"]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(diagram + "\n", encoding="utf-8")
    return append_record(record, runs_path)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Q1: Shor order finding on Aer (toy size), with an evidence record")
    parser.add_argument("--n", type=int, default=15, help=f"modulus, toy size (4 to {MAX_TOY_N})")
    parser.add_argument("--a", type=int, default=None, help="base (default depends on N)")
    parser.add_argument("--shots", type=int, default=1024)
    parser.add_argument("--no-save", action="store_true", help="print the result, write nothing")
    parser.add_argument("--out", type=Path, default=RUNS_PATH, help="evidence file")
    args = parser.parse_args(argv)

    record, diagram = run_q1(args.n, args.a, args.shots)
    res, chi = record["result"], record["result"]["chi_square_vs_theory"]
    print(f"Q1  N = {args.n}, a = {record['problem']['a']}, {record['shots']} shots  ({record['label']})")
    print(f"versions {record['versions']}  code {record['code']}")
    print(f"seed_simulator = seed_transpiler = {record['seed']}   run time {record['run_time_seconds']} s")
    print(f"circuit: {record['circuit']['qubits']} qubits, depth {record['circuit']['depth']}")
    print(f"factors found: {res['factors_found']}  (multiply to N: {res['factors_multiply_to_n']})")
    print(f"success rate {res['success_rate']:.3f}   theory {res['theory_success_rate']:.3f}")
    if chi["chi_square"] is not None:
        print(f"chi-square {chi['chi_square']:.2f}, {chi['dof']} dof, p = {chi['p_value']:.3f}  ({chi['cells']} cells)")
    else:
        print("chi-square: impossible outcomes were measured:", chi["impossible_outcome_shots"], "shots")
    if args.no_save:
        print("not saved (--no-save)")
    else:
        print("saved to", save_run(record, diagram, args.out))
        print("diagram:", record["circuit_diagram"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
