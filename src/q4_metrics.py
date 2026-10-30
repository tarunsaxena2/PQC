"""q4_metrics.py - Q4: measured circuit metrics of the Q2 arithmetic for n = 4, 5, 6 (plan v3 section 10, cut to n = 4..6).

The repeated unit of Shor's circuit is one controlled modular multiplication (Beauregard, src/q2_arith.py). For the toy moduli
N = 15, 21, 35 (n = 4, 5, 6 bits) this module builds that block, counts its qubits and gates, transpiles it to the gate set
{cx, u} with a fixed seed, and records the depth and the two-qubit (cx) count. A full Shor run uses 2n rounds, so the whole
circuit is about 2n times one block: that line is an ESTIMATE and is labelled as one.

    python -m src.q4_metrics                 (adds three records to data/quantum_metrics.json)

These are measurements of a compiled circuit, not of a simulation. They depend on the Qiskit version and the transpiler
settings (stored with every record); another compiler gives other numbers. No extrapolation to 1024 or 2048 bits is made:
real sizes are quoted from the 2n + 3 formula and published estimates, labelled as estimates.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .evidence import ROOT, code_version
from .gatelist import GateList
from .q2_arith import controlled_mult_inplace
from .quantum_env import derive_seed, versions

METRICS_PATH = ROOT / "data" / "quantum_metrics.json"
SCHEMA_VERSION = 1
CASES = {4: 15, 5: 21, 6: 35}                                   # n bits -> toy modulus
BASIS = ["cx", "u"]
OPTIMIZATION_LEVEL = 1
LABEL = "Qiskit transpiler, toy size (compiled circuit metrics, no simulation)"
REQUIRED_KEYS = ("schema_version", "id", "experiment", "timestamp_utc", "label", "problem", "seed_transpiler", "versions",
                 "transpile_settings", "before", "after", "estimate", "code", "notes")
DEFAULT_A = {15: 7, 21: 2, 35: 2}


def build_block(n_mod: int, a: int):
    """One controlled modular multiplication x -> a x mod N on 2n + 3 qubits. Returns (GateList, qubits)."""
    n = n_mod.bit_length()
    control, x, b, flag = 0, list(range(1, 1 + n)), list(range(1 + n, 2 + 2 * n)), 2 + 2 * n
    gl = GateList(3 + 2 * n)
    controlled_mult_inplace(gl, control, x, b, flag, a, n_mod)
    return gl, gl.n


def measure_block(n_mod: int, a: int | None = None) -> dict:
    """Build, transpile and count one block for modulus n_mod."""
    from qiskit import transpile

    a = a if a is not None else DEFAULT_A.get(n_mod, 2)
    n = n_mod.bit_length()
    gl, qubits = build_block(n_mod, a)
    seed = derive_seed(f"q4_metrics_n{n}")
    compiled = transpile(gl.to_qiskit(), basis_gates=BASIS, optimization_level=OPTIMIZATION_LEVEL, seed_transpiler=seed)
    ops = {str(k): int(v) for k, v in compiled.count_ops().items()}
    return {"n": n, "n_mod": n_mod, "a": a, "seed": seed, "qubits": qubits, "gates_before": len(gl),
            "ops_before": gl.count_ops(), "depth_after": int(compiled.depth()), "size_after": int(compiled.size()),
            "cx_after": ops.get("cx", 0), "ops_after": ops}


def make_record(measured: dict, now: datetime | None = None) -> dict:
    """Evidence record for one measured block."""
    now = now or datetime.now(timezone.utc)
    n, rounds = measured["n"], 2 * measured["n"]
    return {
        "schema_version": SCHEMA_VERSION, "id": f"q4_metrics-n{n}-{now:%Y%m%dT%H%M%SZ}", "experiment": "q4_metrics",
        "timestamp_utc": now.isoformat(timespec="seconds"), "label": LABEL,
        "problem": {"kind": "circuit_metrics", "n": n, "N": measured["n_mod"], "a": measured["a"],
                    "block": "one controlled modular multiplication (the repeated unit of iterative phase estimation)"},
        "seed_transpiler": measured["seed"], "versions": versions(),
        "transpile_settings": {"basis_gates": BASIS, "optimization_level": OPTIMIZATION_LEVEL},
        "before": {"qubits": measured["qubits"], "formula_2n_plus_3": 2 * n + 3, "matches_formula": measured["qubits"] == 2 * n + 3,
                   "gates": measured["gates_before"], "ops": measured["ops_before"]},
        "after": {"depth": measured["depth_after"], "size": measured["size_after"], "cx": measured["cx_after"],
                  "ops": measured["ops_after"]},
        "estimate": {"label": "ESTIMATE: a full Shor run has 2n rounds, each about one block; this is not a measurement of the full circuit",
                     "rounds": rounds, "cx_total": measured["cx_after"] * rounds, "depth_total": measured["depth_after"] * rounds},
        "code": code_version(),
        "notes": "Compiled circuit metrics for the Q2 arithmetic, not a simulation. They depend on the Qiskit version and settings stored here.",
    }


def validate_record(rec: dict) -> list:
    """Problems with a metrics record (empty list = valid)."""
    if not isinstance(rec, dict):
        return ["record is not a dict"]
    problems = [f"missing key: {k}" for k in REQUIRED_KEYS if k not in rec]
    if problems:
        return problems
    if rec["label"] != LABEL:
        problems.append(f"label must be {LABEL!r}")
    if not isinstance(rec["seed_transpiler"], int) or isinstance(rec["seed_transpiler"], bool):
        problems.append("seed_transpiler must be an integer")
    for key in ("python", "qiskit", "qiskit_aer"):
        if not rec["versions"].get(key):
            problems.append(f"versions.{key} is missing")
    n = rec["problem"].get("n")
    if rec["before"].get("qubits") != 2 * (n or 0) + 3:
        problems.append("qubits do not match 2n + 3")
    after = rec["after"]
    if not (isinstance(after.get("depth"), int) and after["depth"] > 0 and isinstance(after.get("cx"), int) and after["cx"] > 0):
        problems.append("after.depth and after.cx must be positive integers")
    if rec["estimate"].get("cx_total") != after.get("cx", 0) * 2 * (n or 0):
        problems.append("estimate.cx_total must be cx x 2n")
    if "ESTIMATE" not in str(rec["estimate"].get("label", "")):
        problems.append("the extrapolation must be labelled ESTIMATE")
    if not isinstance(rec["code"], dict) or "commit" not in rec["code"]:
        problems.append("code.commit is missing")
    return problems


def load_metrics(path: Path | str = METRICS_PATH) -> list:
    path = Path(path)
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("records"), list):
        raise ValueError(f"{path} is not a quantum_metrics file")
    return data["records"]


def append_metrics(rec: dict, path: Path | str = METRICS_PATH) -> Path:
    """Validate a record and add it to the file (atomic write)."""
    problems = validate_record(rec)
    if problems:
        raise ValueError("invalid metrics record: " + "; ".join(problems))
    path = Path(path)
    records = load_metrics(path)
    if any(r.get("id") == rec["id"] for r in records):
        raise ValueError(f"a record with id {rec['id']} already exists")
    records.append(rec)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".quantum_metrics_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps({"schema_version": SCHEMA_VERSION, "records": records}, indent=1, ensure_ascii=False) + "\n")
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return path


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Q4: circuit metrics of the Q2 arithmetic for n = 4, 5, 6")
    parser.add_argument("--no-save", action="store_true")
    parser.add_argument("--out", type=Path, default=METRICS_PATH)
    args = parser.parse_args(argv)
    print(f"Q4  one controlled modular multiplication, transpiled to {BASIS}, optimization level {OPTIMIZATION_LEVEL}")
    print(f"{'n':>2} {'N':>3} {'qubits':>6} {'2n+3':>5} {'gates before':>13} {'depth':>7} {'cx':>7} {'cx x 2n (estimate)':>19}")
    for n, n_mod in CASES.items():
        rec = make_record(measure_block(n_mod))
        print(f"{n:>2} {n_mod:>3} {rec['before']['qubits']:>6} {2 * n + 3:>5} {rec['before']['gates']:>13} {rec['after']['depth']:>7} "
              f"{rec['after']['cx']:>7} {rec['estimate']['cx_total']:>19}")
        if not args.no_save:
            append_metrics(rec, args.out)
    print("not saved (--no-save)" if args.no_save else f"saved to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
