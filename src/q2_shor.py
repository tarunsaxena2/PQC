"""q2_shor.py - Shor's order finding at gate level, with iterative phase estimation (Q2, plan v3 section 10).

One control qubit is used again and again. Every round: H, controlled multiplication by a^(2^m) mod N (Beauregard's
gate-level arithmetic from src/q2_arith.py), a phase correction that depends on the bits measured so far (classical
control), H, measurement into a classical bit, reset. The register count is 2n + 3, as in Beauregard's circuit.

    round r (r = 0 .. t-1) uses the exponent 2^(t-1-r) and measures classical bit r;
    the result y = sum of bit_r * 2^r is the phase estimate y / 2^t.

Nothing is looked up. The period and the factors come only from the measured counts: src/shor_core.py does the
continued fractions and the gcd after the measurement. This module never imports it for anything else.

    python -m src.q2_shor --n 15                 (a = 7, adds one record to data/quantum_runs.json)
    python -m src.q2_shor --n 21 --time-round    (time one round first and estimate the full run: plan v3 asks for this)
    python -m src.q2_shor --n 21 --shots 128

Honest label for reports: "gate-level modular arithmetic (Beauregard), iterative phase estimation, Aer simulator, toy size".
"""
from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from .evidence import ROOT, RUNS_PATH, append_record, make_record, validate_record
from .q2_circuit import CONSTRUCTION, IterLayout, describe_circuit, iterative_layout, shor_iterative_circuit  # noqa: F401
from .quantum_env import run_circuit

MAX_TOY_N = 35
DEFAULT_A = {15: 7, 21: 2, 35: 2}
DEFAULT_N_COUNT = {15: 4, 21: 6, 35: 8}
DEFAULT_SHOTS = {15: 1024, 21: 256, 35: 128}
DIAGRAM_DIR = "data/quantum_diagrams"


def exact_distribution(a: int, n_mod: int, n_count: int) -> dict:
    """Exact outcome probabilities of the iterative circuit, from the numpy simulator (second method)."""
    gl, _, _ = shor_iterative_circuit(a, n_mod, n_count)
    return gl.outcome_distribution(0)


# ----------------------------------------------------------------------------- running on Aer
def _summarise(counts: dict, shots: int, a: int, n_mod: int, n_count: int) -> dict:
    from .shor_core import (chi_square_pooled, classical_order, factors_from_bitstring, theory_distribution,
                            theory_success_rate)

    found, success = {}, 0
    for bitstring, count in counts.items():
        factors = factors_from_bitstring(bitstring, a, n_mod, n_count)
        if factors:
            success += count
            found[factors] = found.get(factors, 0) + count
    return {
        "true_period": classical_order(a, n_mod),
        "factors_found": [{"factors": list(f), "shots": c} for f, c in sorted(found.items())],
        "factors_multiply_to_n": all(f[0] * f[1] == n_mod for f in found),
        "success_shots": success, "success_rate": success / shots,
        "theory_success_rate": theory_success_rate(a, n_mod, n_count),
        "chi_square_vs_theory": chi_square_pooled(counts, theory_distribution(a, n_mod, n_count), shots),
    }


def run_q2(n_mod: int, a: int | None = None, shots: int | None = None, n_count: int | None = None,
           now: datetime | None = None, context: str | None = None):
    """Run the iterative Shor circuit on Aer. Returns (evidence record, circuit description); nothing is written.

    context: optional name of the caller (for example stego_analyzer); it is stored in the record's problem block.
    """
    if not 4 <= n_mod <= MAX_TOY_N:
        raise ValueError(f"toy size only: N must be between 4 and {MAX_TOY_N}")
    a = a if a is not None else DEFAULT_A.get(n_mod, 2)
    n_count = n_count or DEFAULT_N_COUNT.get(n_mod, 2 * n_mod.bit_length())
    shots = shots or DEFAULT_SHOTS.get(n_mod, 128)
    now = now or datetime.now(timezone.utc)

    gl, layout, rounds = shor_iterative_circuit(a, n_mod, n_count)
    assert layout.total == 2 * layout.n + 3
    circuit = gl.to_qiskit()
    run = run_circuit(circuit, shots, f"q2_shor_n{n_mod}_a{a}")
    result = _summarise(run["counts"], shots, a, n_mod, n_count)
    try:
        depth = circuit.depth()
    except Exception:                                           # depth of a dynamic circuit is not essential
        depth = None
    info = {"qubits": layout.total, "clbits": n_count, "depth": depth, "ops": gl.count_ops(),
            "gates": len(gl), "rounds": rounds, "construction": CONSTRUCTION}
    path = f"{DIAGRAM_DIR}/q2_shor_n{n_mod}_a{a}_{now:%Y%m%dT%H%M%SZ}.txt"
    record = make_record("q2_shor", {"kind": "shor_iterative", "N": n_mod, "a": a, "n_count": n_count,
                                    **({"context": context} if context else {})}, run, info, result,
                         path, notes="Aer simulator, toy size. Gate-level arithmetic, iterative phase estimation. Success = the "
                                     "measured value gives a period from which gcd finds two factors of N.", now=now)
    return record, describe_circuit(gl, layout, a, rounds)


def time_round(n_mod: int, a: int | None = None, shots: int = 8, n_count: int | None = None) -> dict:
    """Time one round on Aer and estimate the full run (plan v3: 'time one iteration first')."""
    from qiskit import transpile
    from qiskit_aer import AerSimulator

    a = a if a is not None else DEFAULT_A.get(n_mod, 2)
    n_count = n_count or DEFAULT_N_COUNT.get(n_mod, 2 * n_mod.bit_length())
    gl, layout, _ = shor_iterative_circuit(a, n_mod, 1)          # a single round
    circuit = gl.to_qiskit()
    simulator = AerSimulator()
    started = time.perf_counter()
    compiled = transpile(circuit, simulator, seed_transpiler=1)
    transpile_s = time.perf_counter() - started
    started = time.perf_counter()
    simulator.run(compiled, shots=shots, seed_simulator=1).result()
    run_s = time.perf_counter() - started
    per_shot = run_s / shots
    full_shots = DEFAULT_SHOTS.get(n_mod, 128)
    return {"N": n_mod, "qubits": layout.total, "gates_one_round": len(gl), "transpile_s": transpile_s,
            "run_s_for_probe": run_s, "probe_shots": shots, "n_count": n_count, "full_shots": full_shots,
            "estimated_transpile_s": transpile_s * n_count,
            "estimated_run_s": per_shot * n_count * full_shots,
            "estimated_total_s": transpile_s * n_count + per_shot * n_count * full_shots}


def save_run(record: dict, description: str, runs_path: Path = RUNS_PATH, root: Path = ROOT) -> Path:
    """Write the circuit description, then the evidence record (the record is checked first)."""
    problems = validate_record(record)
    if problems:
        raise ValueError("invalid evidence record: " + "; ".join(problems))
    target = root / record["circuit_diagram"]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(description + "\n", encoding="utf-8")
    return append_record(record, runs_path)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Q2: gate-level Shor with iterative phase estimation (Aer, toy size)")
    parser.add_argument("--n", type=int, default=15, help=f"modulus, toy size (4 to {MAX_TOY_N})")
    parser.add_argument("--a", type=int, default=None)
    parser.add_argument("--shots", type=int, default=None)
    parser.add_argument("--n-count", type=int, default=None, help="number of rounds (phase bits)")
    parser.add_argument("--time-round", action="store_true", help="time one round and estimate the full run; run nothing else")
    parser.add_argument("--no-save", action="store_true")
    parser.add_argument("--out", type=Path, default=RUNS_PATH)
    args = parser.parse_args(argv)

    if args.time_round:
        t = time_round(args.n, args.a, n_count=args.n_count)
        print(f"N = {t['N']}: {t['qubits']} qubits, {t['gates_one_round']} gates in one round")
        print(f"one round: transpile {t['transpile_s']:.1f} s, {t['probe_shots']} shots {t['run_s_for_probe']:.2f} s")
        print(f"estimate for {t['n_count']} rounds and {t['full_shots']} shots: transpile {t['estimated_transpile_s']:.0f} s "
              f"+ run {t['estimated_run_s']:.0f} s = about {t['estimated_total_s']:.0f} s")
        return 0

    record, description = run_q2(args.n, args.a, args.shots, args.n_count)
    res, chi = record["result"], record["result"]["chi_square_vs_theory"]
    print(f"Q2  N = {args.n}, a = {record['problem']['a']}, {record['shots']} shots, {record['problem']['n_count']} rounds  ({record['label']})")
    print(f"versions {record['versions']}  code {record['code']}")
    print(f"seed_simulator = seed_transpiler = {record['seed']}   run time {record['run_time_seconds']} s")
    print(f"circuit: {record['circuit']['qubits']} qubits (2n+3), {record['circuit']['gates']} gates before transpilation")
    print(f"factors found: {res['factors_found']}  (multiply to N: {res['factors_multiply_to_n']})")
    print(f"success rate {res['success_rate']:.3f}   theory {res['theory_success_rate']:.3f}")
    if chi["chi_square"] is not None:
        print(f"chi-square {chi['chi_square']:.2f}, {chi['dof']} dof, p = {chi['p_value']:.3f}  ({chi['cells']} cells)")
    else:
        print("chi-square: impossible outcomes were measured:", chi["impossible_outcome_shots"], "shots")
    if args.no_save:
        print("not saved (--no-save)")
    else:
        print("saved to", save_run(record, description, args.out))
        print("description:", record["circuit_diagram"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
