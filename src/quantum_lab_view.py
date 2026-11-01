"""quantum_lab_view.py - rows and series for the Quantum Lab dashboard page (no Streamlit here, so it can be tested).

Reads data/quantum_runs.json, data/quantum_metrics.json and the circuit-description files; runs the evidence gate and the
static guard for the verification table. Every quantum result is Aer simulator, toy size.
"""
from __future__ import annotations

from pathlib import Path

from . import evidence_gate, q3_cipher, q4_metrics
from .evidence import ROOT, RUNS_PATH, load_runs
from .shor_core import theory_distribution as shor_theory
from .static_guard import scan_files

LABEL = "Aer simulator, toy size"
SHOR = ("q1_shor", "q2_shor")


def load_all(runs_path=RUNS_PATH, metrics_path=q4_metrics.METRICS_PATH) -> tuple:
    """(runs, metrics); a missing file gives an empty list."""
    return load_runs(runs_path), q4_metrics.load_metrics(metrics_path)


def question(record: dict) -> str:
    """What the run asked, in words."""
    p = record["problem"]
    if record["experiment"] in SHOR:
        extra = f", {p['context']}" if p.get("context") else ""
        return f"factor N = {p['N']} with a = {p['a']}, {p['n_count']} phase bits{extra}"
    if record["experiment"] == "q3_grover":
        return f"find the key of pairs made by secret 0x{p['instance_secret']:02X}, {p['iterations']} iteration(s)"
    return record["experiment"]


def evidence_rows(runs: list) -> list:
    """One row per run record."""
    rows = []
    for r in runs:
        res, chi = r["result"], r["result"].get("chi_square_vs_theory") or {}
        rows.append({"experiment": r["experiment"], "question": question(r), "shots": r["shots"],
                     "success %": round(100 * res["success_rate"], 1), "theory %": round(100 * res["theory_success_rate"], 1),
                     "fit p": None if chi.get("p_value") is None else round(chi["p_value"], 3), "fit test": chi.get("test") or "chi-square",
                     "qubits": r["circuit"].get("qubits"), "seed": r["seed"], "run time s": r["run_time_seconds"],
                     "qiskit": r["versions"]["qiskit"], "aer": r["versions"]["qiskit_aer"], "code": r["code"]["commit"],
                     "uncommitted code": "yes" if r["code"].get("dirty") else "no", "id": r["id"]})
    return rows


def histogram_rows(record: dict, top: int = 24) -> list:
    """Measured counts against the expected counts, for one record (the most frequent outcomes first)."""
    shots, p = record["shots"], record["problem"]
    if record["experiment"] in SHOR:
        theory = shor_theory(p["a"], p["N"], p["n_count"])
        width = p["n_count"]
    elif record["experiment"] == "q3_grover":
        theory = q3_cipher.theory_distribution(record["result"]["solutions"], p["iterations"])
        width = 8
    else:
        return []
    measured = {int(bits, 2): c for bits, c in record["counts"].items()}
    outcomes = sorted(set(measured) | {y for y, q in theory.items() if shots * q >= 0.5}, key=lambda y: (-measured.get(y, 0), y))
    return [{"outcome": format(y, f"0{width}b"), "value": y, "measured": measured.get(y, 0), "expected": round(shots * theory[y], 2)}
            for y in outcomes[:top]]


def grover_curve_rows(runs: list, secret: int | None = None) -> list:
    """Success against iterations, measured and theory, for one secret (default: the secret with the most records)."""
    grover = [r for r in runs if r["experiment"] == "q3_grover"]
    if not grover:
        return []
    if secret is None:
        counts: dict = {}
        for r in grover:
            counts[r["problem"]["instance_secret"]] = counts.get(r["problem"]["instance_secret"], 0) + 1
        secret = max(counts, key=lambda s: (counts[s], -s))
    best: dict = {}
    for r in grover:
        if r["problem"]["instance_secret"] == secret:
            best[r["problem"]["iterations"]] = r
    return [{"iterations": k, "measured %": round(100 * r["result"]["success_rate"], 1),
             "theory %": round(100 * r["result"]["theory_success_rate"], 1), "secret": f"0x{secret:02X}"}
            for k, r in sorted(best.items())]


def metrics_rows(metrics: list) -> list:
    """Q4: one controlled modular multiplication per n, measured, plus the labelled 2n-round estimate."""
    return [{"n": r["problem"]["n"], "N": r["problem"]["N"], "qubits": r["before"]["qubits"], "2n+3": r["before"]["formula_2n_plus_3"],
             "gates before": r["before"]["gates"], "depth after": r["after"]["depth"], "cx after": r["after"]["cx"],
             "ESTIMATE cx x 2n": r["estimate"]["cx_total"], "qiskit": r["versions"]["qiskit"], "code": r["code"]["commit"]}
            for r in sorted(metrics, key=lambda r: r["problem"]["n"])]


def description_text(record: dict, root: Path = ROOT) -> str:
    """The circuit-description file of a record, or a sentence saying it is missing."""
    path = root / record["circuit_diagram"]
    return path.read_text(encoding="utf-8") if path.is_file() else f"(file {record['circuit_diagram']} is missing)"


def verification_rows(runs_path=RUNS_PATH, metrics_path=q4_metrics.METRICS_PATH, root: Path = ROOT, builders=None) -> list:
    """The evidence gate and the static guard as a table: one row per check."""
    builders = list(builders if builders is not None else evidence_gate.BUILDERS)
    outcome = evidence_gate.check_gate(runs_path, metrics_path, root, builders=builders)
    problems = outcome["problems"]
    rows = [{"check": "Evidence gate (records, versions, recomputation, change-the-question, fit, static guard)",
             "status": "FAIL" if problems else "PASS", "detail": f"{len(problems)} problem(s)" if problems else
             f"{outcome.get('runs', 0)} run record(s) and {outcome.get('metrics', 0)} metrics record(s) agree with their counts"}]
    rows += [{"check": "gate problem", "status": "FAIL", "detail": p} for p in problems]
    rows += [{"check": "gate note", "status": "note", "detail": n} for n in outcome["notes"]]
    for builder in builders:
        found = scan_files([root / builder])
        rows.append({"check": f"Static guard: {builder}", "status": "FAIL" if found else "PASS",
                     "detail": "; ".join(found) if found else "no classical shortcut found"})
    return rows
