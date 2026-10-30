"""q3_run.py - Q3: run Grover on the toy cipher on Aer and save evidence records.

    python -m src.q3_run --secret 0xA7                  (optimal number of iterations, one record)
    python -m src.q3_run --secret 0xA7 --iterations 6
    python -m src.q3_run --secret 0xA7 --curve          (iterations 0 .. optimal + 3, one record each: success against theory)
    python -m src.q3_run --secret 0x3C                  (change the question: other key, no code change)

The secret key is used only to make the two known plaintext pairs (src/q3_cipher.py). The circuit sees the pairs only.
Success = the measured key is consistent with both pairs. Every run is compared with the exact theory, sin^2((2k + 1) theta),
by a chi-square test over all 256 keys. Aer simulator, toy size.
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from .evidence import ROOT, RUNS_PATH, append_record, make_record, validate_record
from .q3_circuit import KEY, TOTAL_QUBITS, build_diffusion, build_grover, build_oracle
from .q3_cipher import (KEY_SPACE, make_instance, optimal_iterations, theory_distribution, theory_success)
from .fit_tests import chi_square_binned
from .quantum_env import run_circuit

DEFAULT_SHOTS = 1024
DIAGRAM_DIR = "data/quantum_diagrams"
CONSTRUCTION = ("toy 2-round cipher (PRESENT S-box, 8-bit key, 4-bit block); oracle built as reversible gates from the cipher "
                "with two known plaintext pairs; diffusion operator; 16 qubits")


def describe_circuit(pairs, iterations: int, gates: int) -> str:
    oracle, diffusion = build_oracle(pairs), build_diffusion()
    return "\n".join([
        f"Grover search on a toy cipher, {iterations} iteration(s), {TOTAL_QUBITS} qubits",
        "registers: key q0..q7 | state 1 q8..q11 | state 2 q12..q15", f"construction: {CONSTRUCTION}",
        f"known pairs (plaintext, ciphertext): {pairs}", "",
        "start: H on the 8 key qubits",
        f"each iteration: oracle ({len(oracle)} gates) then diffusion ({len(diffusion)} gates)",
        "  oracle: compute E_k(p1) and E_k(p2) into the state registers (xor ka, S-box, xor kb, S-box, xor ka),",
        "          flip the state bits where the ciphertext bit is 0, multi-controlled Z on the 8 state qubits,",
        "          undo the flips, uncompute the cipher",
        "  diffusion: H, X, multi-controlled Z, X, H on the key qubits",
        "end: measure the 8 key qubits", "", f"gates before transpilation: {gates} (plus measurement)"])


def run_q3(secret: int, iterations: int | None = None, shots: int = DEFAULT_SHOTS, now: datetime | None = None):
    """Run Grover once. Returns (evidence record, circuit description); nothing is written."""
    instance = make_instance(secret)
    pairs, solutions = instance["pairs"], instance["solutions"]
    iterations = optimal_iterations(len(solutions)) if iterations is None else iterations
    now = now or datetime.now(timezone.utc)

    gl = build_grover(pairs, iterations)
    circuit = gl.to_qiskit(measure_qubits=list(KEY))
    run = run_circuit(circuit, shots, f"q3_grover_k{secret:02x}_i{iterations}")
    counts = run["counts"]
    solution_set = set(solutions)
    success = sum(c for bits, c in counts.items() if int(bits, 2) in solution_set)
    top_key = max(counts, key=counts.get)
    result = {
        "solutions": solutions, "n_solutions": len(solutions), "secret": secret,
        "success_shots": success, "success_rate": success / shots,
        "theory_success_rate": theory_success(len(solutions), iterations),
        "optimal_iterations": optimal_iterations(len(solutions)),
        "most_common_key": int(top_key, 2), "most_common_key_is_a_solution": int(top_key, 2) in solution_set,
        "recovered_the_secret": len(solutions) == 1 and int(top_key, 2) == secret,
        "chi_square_vs_theory": chi_square_binned(counts, theory_distribution(solutions, iterations), shots),
    }
    try:
        depth = circuit.depth()
    except Exception:
        depth = None
    info = {"qubits": TOTAL_QUBITS, "clbits": len(KEY), "depth": depth, "ops": gl.count_ops(), "gates": len(gl),
            "construction": CONSTRUCTION}
    path = f"{DIAGRAM_DIR}/q3_grover_key{secret:02x}_i{iterations}_{now:%Y%m%dT%H%M%SZ}.txt"
    problem = {"kind": "grover", "n_key": 8, "block_bits": 4, "pairs": pairs, "iterations": iterations,
               "instance_secret": secret}
    record = make_record("q3_grover", problem, run, info, result, path,
                         notes="Aer simulator, toy size. The secret key only made the two known pairs; the oracle is built from "
                               "the cipher gates and those pairs.", now=now)
    return record, describe_circuit(pairs, iterations, len(gl))


def save_run(record: dict, description: str, runs_path: Path = RUNS_PATH, root: Path = ROOT) -> Path:
    problems = validate_record(record)
    if problems:
        raise ValueError("invalid evidence record: " + "; ".join(problems))
    target = root / record["circuit_diagram"]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(description + "\n", encoding="utf-8")
    return append_record(record, runs_path)


def _print(record: dict) -> None:
    res, chi = record["result"], record["result"]["chi_square_vs_theory"]
    chi_text = (f"{chi['test']} p = {chi['p_value']:.3f}" if chi["p_value"] is not None else "no test possible (one bin)")
    print(f"k = {record['problem']['iterations']:>2}  success {res['success_rate']:.3f}  theory {res['theory_success_rate']:.3f}  "
          f"top key 0x{res['most_common_key']:02X}  {chi_text}  run {record['run_time_seconds']} s")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Q3: Grover on a toy cipher (Aer, toy size)")
    parser.add_argument("--secret", type=lambda s: int(s, 0), default=0xA7, help="secret key 0..255 (makes the two pairs)")
    parser.add_argument("--iterations", type=int, default=None, help="default: the optimal number")
    parser.add_argument("--curve", action="store_true", help="iterations 0 .. optimal + 3, one record each")
    parser.add_argument("--shots", type=int, default=DEFAULT_SHOTS)
    parser.add_argument("--no-save", action="store_true")
    parser.add_argument("--out", type=Path, default=RUNS_PATH)
    args = parser.parse_args(argv)

    instance = make_instance(args.secret)
    best = optimal_iterations(len(instance["solutions"]))
    runs = range(0, best + 4) if args.curve else [args.iterations if args.iterations is not None else best]
    print(f"Q3  secret 0x{args.secret:02X}, pairs {instance['pairs']}, {len(instance['solutions'])} consistent key(s) "
          f"{[hex(k) for k in instance['solutions']]}, optimal iterations {best}")
    for k in runs:
        record, description = run_q3(args.secret, k, args.shots)
        _print(record)
        if not args.no_save:
            save_run(record, description, args.out)
    print("not saved (--no-save)" if args.no_save else f"saved to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
