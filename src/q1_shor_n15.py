"""q1_shor_n15.py - Q1: Shor's order finding for N = 15 on the Aer simulator, with an evidence record.

Circuit (built from gates, nothing is looked up from a matrix):
    counting register  n_count qubits, each starts in H
    work register      4 qubits, starts as |1>
    qubit k controls   U^(2^k): multiply the work register by a^(2^k) mod 15 (SWAP and X gates, see shor_core)
    then               inverse QFT (H, controlled-phase and SWAP gates) and measurement

Construction label for reports: "hand-compiled controlled multipliers, N = 15 only". It is not a general
modular-arithmetic circuit; that is Q2 (Week 3).

Run:  python -m src.q1_shor_n15            (adds one record to data/quantum_runs.json)
      python -m src.q1_shor_n15 --no-save  (prints only)
"""
from __future__ import annotations

import argparse
import math
import sys
from pathlib import Path

from qiskit import QuantumCircuit

from .evidence import RUNS_PATH, append_record, make_record
from .quantum_env import run_circuit
from .shor_core import (COPRIME_A, N15, N_WORK, PATTERNS, chi_square_vs_theory, classical_order,
                        factors_from_bitstring, multiplier_for, theory_distribution, theory_success_rate)

DEFAULT_A = 7
DEFAULT_N_COUNT = 4
EXPECTED_FACTORS = (3, 5)
CONSTRUCTION = "hand-compiled controlled multipliers (SWAP/X patterns), N = 15 only; inverse QFT from H, CP, SWAP"


def multiplier_circuit(m: int) -> QuantumCircuit:
    """4-qubit circuit that maps the work register x -> (m * x) mod 15 for x = 1..14 (see shor_core for 0 and 15)."""
    if m not in PATTERNS:
        raise ValueError(f"m={m} must be one of {sorted(PATTERNS)} (coprime to {N15})")
    qc = QuantumCircuit(N_WORK)
    for op in PATTERNS[m]:
        if op[0] == "swap":
            qc.swap(op[1], op[2])
        else:
            qc.x(op[1])
    return qc


def controlled_u(a: int, power: int):
    """Controlled gate for U^power (multiply by a^power mod 15). Qubit order: [control, work0..work3].

    Returns None when a^power = 1 (mod 15): that gate does nothing, so the circuit leaves it out.
    """
    m = multiplier_for(a, power)
    if m == 1:
        return None
    return multiplier_circuit(m).to_gate(label=f"x{m} mod {N15}").control()


def qft_dagger(n: int):
    """Inverse quantum Fourier transform on n qubits, as a gate."""
    qc = QuantumCircuit(n)
    for qubit in range(n // 2):
        qc.swap(qubit, n - qubit - 1)
    for j in range(n):
        for m in range(j):
            qc.cp(-math.pi / float(2 ** (j - m)), m, j)
        qc.h(j)
    qc.name = "QFT_dagger"
    return qc.to_gate()


def build_shor_circuit(a: int = DEFAULT_A, n_count: int = DEFAULT_N_COUNT) -> QuantumCircuit:
    """Build the order-finding circuit for N = 15 and base a (not run)."""
    multiplier_for(a, 1)                                   # rejects a that shares a factor with 15
    qc = QuantumCircuit(n_count + N_WORK, n_count)
    work = list(range(n_count, n_count + N_WORK))
    for q in range(n_count):
        qc.h(q)
    qc.x(work[0])                                          # work register starts as |1>
    for q in range(n_count):
        gate = controlled_u(a, 2 ** q)
        if gate is not None:
            qc.append(gate, [q] + work)
    qc.append(qft_dagger(n_count), range(n_count))
    qc.measure(range(n_count), range(n_count))
    return qc


def run_q1(shots: int = 1024, a: int = DEFAULT_A, n_count: int = DEFAULT_N_COUNT) -> dict:
    """Run Q1 once and return the evidence record (not yet saved)."""
    circuit = build_shor_circuit(a, n_count)
    run = run_circuit(circuit, shots, f"q1_shor_n15_a{a}")
    counts = run["counts"]

    success_shots = sum(c for b, c in counts.items()
                        if factors_from_bitstring(b, a, N15, n_count) == EXPECTED_FACTORS)
    theory = theory_distribution(a, n_count)
    result = {
        "true_period": classical_order(a),
        "factors_expected": list(EXPECTED_FACTORS),
        "success_shots": success_shots,
        "success_rate": success_shots / shots,
        "theory_success_rate": theory_success_rate(a, n_count),
        "theory_outcomes": None if theory is None else {str(k): p for k, p in sorted(theory.items())},
        "chi_square_vs_theory": None if theory is None else chi_square_vs_theory(counts, theory, shots),
    }
    circuit_info = {
        "qubits": circuit.num_qubits,
        "clbits": circuit.num_clbits,
        "depth": circuit.depth(),
        "ops": {str(k): int(v) for k, v in circuit.count_ops().items()},
        "construction": CONSTRUCTION,
    }
    return make_record("q1_shor_n15", {"kind": "shor", "N": N15, "a": a, "n_count": n_count},
                       run, circuit_info, result,
                       notes="Aer simulator, toy size. Success needs the guessed period to give both factors of 15.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Q1: Shor N = 15 on Aer, with an evidence record")
    parser.add_argument("--shots", type=int, default=1024)
    parser.add_argument("--a", type=int, default=DEFAULT_A, choices=COPRIME_A)
    parser.add_argument("--no-save", action="store_true", help="print the result but do not write a record")
    parser.add_argument("--out", type=Path, default=RUNS_PATH, help="evidence file (default data/quantum_runs.json)")
    args = parser.parse_args(argv)

    rec = run_q1(args.shots, args.a)
    res = rec["result"]
    chi = res["chi_square_vs_theory"]
    print(f"Q1  N = 15, a = {args.a}, {rec['shots']} shots, seed {rec['seed']}  ({rec['label']})")
    print(f"versions: {rec['versions']}   code: {rec['code']}")
    print(f"counts: {rec['counts']}")
    print(f"success rate {res['success_rate']:.3f} (theory {res['theory_success_rate']})")
    if chi and chi["chi_square"] is not None:
        print(f"chi-square {chi['chi_square']:.2f} with {chi['dof']} dof, p = {chi['p_value']:.3f}")
    if args.no_save:
        print("not saved (--no-save)")
    else:
        print("saved to", append_record(rec, args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
