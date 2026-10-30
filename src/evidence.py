"""evidence.py - the evidence record for every quantum run (Phase 2, Q1).

Every run is stored in data/quantum_runs.json as one record. The record names the backend, the toy size,
the seed, the library versions, the raw counts, the circuit and the code version, so a result in a report
can be traced to one run. The evidence gate (Week 3) will fail if a run has no record.

    make_record(...)      build one record from a quantum_env.run_circuit() result
    validate_record(rec)  list of problems (empty list = valid)
    append_record(rec)    validate, then add to the file (atomic write)
    load_runs(path)       all stored records

This module needs no quantum library.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .quantum_env import RUN_LABEL

ROOT = Path(__file__).resolve().parents[1]
RUNS_PATH = ROOT / "data" / "quantum_runs.json"
SCHEMA_VERSION = 1
REQUIRED_KEYS = ("schema_version", "id", "experiment", "timestamp_utc", "label", "backend", "problem", "shots",
                 "seed", "seed_simulator", "seed_transpiler", "seed_label", "run_time_seconds", "versions",
                 "counts", "circuit", "circuit_diagram", "result", "code")
REQUIRED_VERSION_KEYS = ("python", "qiskit", "qiskit_aer")


EVIDENCE_PATHS = ("data/quantum_runs.json", "data/quantum_diagrams", "data/quantum_metrics.json")      # outputs of runs, not code


def code_version(root: Path = ROOT, exclude: tuple = EVIDENCE_PATHS) -> dict:
    """Git commit of the code that made the run, and whether code files had uncommitted changes.

    The evidence files themselves (the records and the diagrams) do not count as changed code; callers can
    exclude more generated files with `exclude`.
    """
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=root, capture_output=True,
                                text=True, timeout=15, check=True).stdout.strip()
        status = subprocess.run(["git", "status", "--porcelain", "--", ".", *(f":(exclude){p}" for p in exclude)],
                                cwd=root, capture_output=True, text=True, timeout=15, check=True).stdout.strip()
        return {"commit": commit, "dirty": bool(status)}
    except (OSError, subprocess.SubprocessError):
        return {"commit": "unknown", "dirty": None}


def make_record(experiment: str, problem: dict, run: dict, circuit_info: dict, result: dict,
                diagram_path: str, notes: str = "", now: datetime | None = None) -> dict:
    """Build one evidence record. `run` is the dict returned by quantum_env.run_circuit().

    diagram_path is the circuit diagram file of this run (relative to the repository root).
    """
    now = now or datetime.now(timezone.utc)
    tag = hashlib.sha1(json.dumps(problem, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:6]
    return {
        "schema_version": SCHEMA_VERSION,
        # experiment, second, and a short hash of the question: runs of different questions never share an id
        "id": f"{experiment}-{now:%Y%m%dT%H%M%SZ}-{tag}",
        "experiment": experiment,
        "timestamp_utc": now.isoformat(timespec="seconds"),
        "label": run["label"],
        "backend": run["backend"],
        "problem": copy.deepcopy(problem),
        "shots": run["shots"],
        "seed": run["seed"],
        "seed_simulator": run["seed_simulator"],
        "seed_transpiler": run["seed_transpiler"],
        "seed_label": run["seed_label"],
        "run_time_seconds": run["run_time_seconds"],
        "versions": copy.deepcopy(run["versions"]),
        "counts": dict(sorted(run["counts"].items())),
        "circuit": copy.deepcopy(circuit_info),
        "circuit_diagram": diagram_path,
        "result": copy.deepcopy(result),
        "code": code_version(),
        "notes": notes,
    }


def validate_record(rec: dict) -> list:
    """Return a list of problems with a record. An empty list means the record is valid."""
    if not isinstance(rec, dict):
        return ["record is not a dict"]
    problems = [f"missing key: {k}" for k in REQUIRED_KEYS if k not in rec]
    if problems:
        return problems
    if rec["label"] != RUN_LABEL:
        problems.append(f"label must be {RUN_LABEL!r}")
    if rec["backend"] != "AerSimulator":
        problems.append("backend must be 'AerSimulator'")
    if not isinstance(rec["id"], str) or not rec["id"]:
        problems.append("id must be a non-empty string")
    for key in ("seed", "seed_simulator", "seed_transpiler"):
        if not isinstance(rec[key], int) or isinstance(rec[key], bool):
            problems.append(f"{key} must be an integer")
    run_time = rec["run_time_seconds"]
    if isinstance(run_time, bool) or not isinstance(run_time, (int, float)) or run_time < 0:
        problems.append("run_time_seconds must be a number of 0 or more")
    if not isinstance(rec["circuit_diagram"], str) or not rec["circuit_diagram"]:
        problems.append("circuit_diagram must be the path of the diagram file")
    for key in REQUIRED_VERSION_KEYS:
        if not isinstance(rec["versions"], dict) or not rec["versions"].get(key):
            problems.append(f"versions.{key} is missing")
    counts = rec["counts"]
    if not isinstance(counts, dict) or not counts or not all(isinstance(v, int) and v >= 0 for v in counts.values()):
        problems.append("counts must be a non-empty dict of non-negative integers")
    elif sum(counts.values()) != rec["shots"]:
        problems.append("counts do not add up to shots")
    if not isinstance(rec["code"], dict) or "commit" not in rec["code"]:
        problems.append("code.commit is missing")
    return problems


def load_runs(path: Path | str = RUNS_PATH) -> list:
    """All stored records ([] if the file does not exist yet)."""
    path = Path(path)
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise ValueError(f"{path} is not a quantum_runs file (expected {{'schema_version', 'runs'}})")
    return data["runs"]


def append_record(rec: dict, path: Path | str = RUNS_PATH) -> Path:
    """Validate a record and add it to the file. Nothing is written if the record is invalid."""
    problems = validate_record(rec)
    if problems:
        raise ValueError("invalid evidence record: " + "; ".join(problems))
    path = Path(path)
    runs = load_runs(path)
    if any(r.get("id") == rec["id"] for r in runs):
        raise ValueError(f"a record with id {rec['id']} already exists")
    runs.append(rec)
    text = json.dumps({"schema_version": SCHEMA_VERSION, "runs": runs}, indent=1, ensure_ascii=False) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".quantum_runs_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return path
