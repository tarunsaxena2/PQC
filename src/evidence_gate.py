"""evidence_gate.py - the evidence gate (plan v3, 'QL'): every quantum result must be backed by a record that can be checked.

    python -m src.evidence_gate                      prints every problem and exits 1 if there is one

The gate FAILS when:
    records       a record is invalid, an id is repeated, or its circuit-diagram file is missing
    versions      a record was made on uncommitted code (code.dirty is not False): its numbers name no version
    required runs a run that must exist has no record (REQUIRED_RUNS), or a Q4 metrics record is missing
    recomputation the result stored in a record does not follow from its raw counts (rule 2: results come only from
                  measured outcomes). Shor: success and factors are recomputed with the same continued fractions and gcd;
                  Grover: the consistent keys are recomputed from the known pairs, the success from the counts
    change the question  fewer than two different questions were answered by the same code, or the answers did not change.
                  Shor: two different N with different factors, or (if only one N was possible) two different a whose
                  measured outcome sets differ (different orders). Grover: two secrets with different recovered keys
    fit           a measured distribution is rejected by its theory (p < 0.001) or contains an impossible outcome
    static guard  a circuit builder contains a classical shortcut (rule 8)
Optional runs (OPTIONAL_RUNS) that exist are checked like the others; if they are missing the gate only notes it.
"""
from __future__ import annotations

import sys
from pathlib import Path

from . import q4_metrics
from .evidence import ROOT, RUNS_PATH, load_runs, validate_record
from .q3_cipher import encrypt, optimal_iterations, solutions
from .shor_core import factors_from_bitstring
from .static_guard import scan_files

BUILDERS = ["src/q1_circuit.py", "src/q2_arith.py", "src/gatelist.py", "src/q2_circuit.py", "src/q3_circuit.py", "stego_analyzer/quantum_stage.py"]
REQUIRED_RUNS = [("q1_shor", {"N": 15}), ("q1_shor", {"N": 21}), ("q2_shor", {"N": 15})]
OPTIONAL_RUNS = [("q2_shor", {"N": 21})]
REQUIRED_GROVER_SECRETS = 2
REQUIRED_METRICS_N = (4, 5, 6)
P_LIMIT = 0.001


def _matches(record: dict, experiment: str, want: dict) -> bool:
    return record.get("experiment") == experiment and all(record.get("problem", {}).get(k) == v for k, v in want.items())


def _check_records(runs: list, root: Path) -> list:
    problems, seen = [], set()
    for rec in runs:
        rid = rec.get("id", "<no id>")
        problems += [f"{rid}: {p}" for p in validate_record(rec)]
        if rid in seen:
            problems.append(f"{rid}: id is repeated")
        seen.add(rid)
        diagram = rec.get("circuit_diagram")
        if isinstance(diagram, str) and diagram and not (root / diagram).is_file():
            problems.append(f"{rid}: circuit diagram file {diagram} is missing")
        code = rec.get("code") or {}
        if code.get("dirty") is not False:
            problems.append(f"{rid}: made on uncommitted code (code.dirty = {code.get('dirty')!r}); run it again from a clean tree")
        chi = (rec.get("result") or {}).get("chi_square_vs_theory") or {}
        if chi.get("impossible_outcome_shots"):
            problems.append(f"{rid}: {chi['impossible_outcome_shots']} shots gave an outcome the theory calls impossible")
        elif chi.get("p_value") is not None and chi["p_value"] < P_LIMIT:
            problems.append(f"{rid}: the measured distribution is rejected by the theory (p = {chi['p_value']:.2g})")
    return problems


def _recompute_shor(rec: dict) -> list:
    p, res = rec["problem"], rec["result"]
    a, n, t = p["a"], p["N"], p["n_count"]
    found, success = {}, 0
    for bits, count in rec["counts"].items():
        factors = factors_from_bitstring(bits, a, n, t)
        if factors:
            success += count
            found[factors] = found.get(factors, 0) + count
    problems = []
    if success != res.get("success_shots"):
        problems.append(f"{rec['id']}: stored success_shots {res.get('success_shots')} but the counts give {success}")
    stored = {tuple(item["factors"]): item["shots"] for item in res.get("factors_found", [])}
    if stored != found:
        problems.append(f"{rec['id']}: stored factors {stored} do not follow from the counts {found}")
    if any(f[0] * f[1] != n for f in found):
        problems.append(f"{rec['id']}: factors found do not multiply to N = {n}")
    return problems


def _recompute_grover(rec: dict) -> list:
    p, res = rec["problem"], rec["result"]
    pairs = p["pairs"]
    problems = []
    secret = p.get("instance_secret")
    if secret is not None and any(encrypt(secret, pt) != ct for pt, ct in pairs):
        problems.append(f"{rec['id']}: the known pairs were not made by the stated secret key")
    keys = solutions(pairs)
    if res.get("solutions") != keys:
        problems.append(f"{rec['id']}: stored solutions {res.get('solutions')} but the pairs allow {keys}")
    success = sum(c for bits, c in rec["counts"].items() if int(bits, 2) in set(keys))
    if success != res.get("success_shots"):
        problems.append(f"{rec['id']}: stored success_shots {res.get('success_shots')} but the counts give {success}")
    return problems


def _check_recomputation(runs: list) -> list:
    problems = []
    for rec in runs:
        if validate_record(rec):
            continue                                              # already reported; do not recompute from a broken record
        try:
            if rec["experiment"] in ("q1_shor", "q2_shor"):
                problems += _recompute_shor(rec)
            elif rec["experiment"] == "q3_grover":
                problems += _recompute_grover(rec)
        except (KeyError, TypeError, ValueError) as error:
            problems.append(f"{rec.get('id', '<no id>')}: cannot recompute the result ({type(error).__name__}: {error})")
    return problems


def _check_required(runs: list) -> tuple:
    problems, notes = [], []
    for experiment, want in REQUIRED_RUNS:
        if not any(_matches(r, experiment, want) for r in runs):
            problems.append(f"no record for the required run {experiment} {want}")
    for experiment, want in OPTIONAL_RUNS:
        if not any(_matches(r, experiment, want) for r in runs):
            notes.append(f"optional run not done: {experiment} {want}")
    secrets = {r["problem"].get("instance_secret") for r in runs if r.get("experiment") == "q3_grover"}
    if len(secrets) < REQUIRED_GROVER_SECRETS:
        problems.append(f"q3_grover needs records for {REQUIRED_GROVER_SECRETS} different secrets, found {len(secrets)}")
    return problems, notes


def _check_change_the_question(runs: list) -> list:
    """Same code, different question, different answer (rule 6)."""
    problems = []
    for experiment in ("q1_shor", "q2_shor"):
        valid = [r for r in runs if r.get("experiment") == experiment and not validate_record(r)]
        if not valid:
            continue
        by_n: dict = {}
        for r in valid:
            by_n.setdefault(r["problem"]["N"], set()).update(tuple(i["factors"]) for i in r["result"].get("factors_found", []))
        if len(by_n) >= 2:
            sets = list(by_n.values())
            if any(a & b for i, a in enumerate(sets) for b in sets[i + 1:]):
                problems.append(f"{experiment}: different N gave the same factors: {by_n}")
            if any(not s for s in sets):
                problems.append(f"{experiment}: a run found no factors: {by_n}")
            continue
        n = next(iter(by_n))
        support = {}                                              # a -> set of measured outcomes
        for r in valid:
            support.setdefault(r["problem"]["a"], set()).update(r["counts"])
        if len(support) < 2:
            problems.append(f"{experiment}: change-the-question needs runs for two different N (or two different a), "
                            f"found N = {n}, a = {sorted(support)}")
        elif len({frozenset(s) for s in support.values()}) < 2:
            problems.append(f"{experiment}: different a gave the same set of outcomes, so the answer did not change "
                            f"(use values of a with different orders): a = {sorted(support)}")
    best: dict = {}
    for r in runs:
        if r.get("experiment") == "q3_grover" and not validate_record(r):
            res, secret = r["result"], r["problem"].get("instance_secret")
            if r["problem"].get("iterations") == res.get("optimal_iterations"):
                best[secret] = res.get("most_common_key")
                if len(res.get("solutions", [])) == 1 and not res.get("recovered_the_secret"):
                    problems.append(f"{r['id']}: at the optimal number of iterations the secret was not recovered")
    if len(best) < REQUIRED_GROVER_SECRETS:
        problems.append(f"q3_grover: change-the-question needs runs at the optimal iterations for {REQUIRED_GROVER_SECRETS} secrets, found {len(best)}")
    elif len(set(best.values())) < len(best):
        problems.append(f"q3_grover: different secrets gave the same key: {best}")
    return problems


def _check_metrics(metrics: list) -> list:
    problems = []
    for rec in metrics:
        problems += [f"{rec.get('id', '<no id>')}: {p}" for p in q4_metrics.validate_record(rec)]
        if (rec.get("code") or {}).get("dirty") is not False:
            problems.append(f"{rec.get('id', '<no id>')}: made on uncommitted code")
    present = {rec.get("problem", {}).get("n") for rec in metrics}
    for n in REQUIRED_METRICS_N:
        if n not in present:
            problems.append(f"no Q4 metrics record for n = {n}")
    return problems


def check_gate(runs_path: Path | str = RUNS_PATH, metrics_path: Path | str = q4_metrics.METRICS_PATH, root: Path = ROOT,
               builders=None) -> dict:
    """Run every check. Returns {"problems": [...], "notes": [...]}; the gate passes when there are no problems."""
    problems, notes = [], []
    try:
        runs = load_runs(runs_path)
    except (OSError, ValueError) as error:
        return {"problems": [f"cannot read the evidence file {runs_path}: {error}"], "notes": []}
    try:
        metrics = q4_metrics.load_metrics(metrics_path)
    except (OSError, ValueError) as error:
        metrics = []
        problems.append(f"cannot read the metrics file {metrics_path}: {error}")
    required, notes = _check_required(runs)
    problems += _check_records(runs, root) + required + _check_recomputation(runs) + _check_change_the_question(runs)
    problems += _check_metrics(metrics)
    problems += scan_files([root / b for b in (builders if builders is not None else BUILDERS)])
    return {"problems": problems, "notes": notes, "runs": len(runs), "metrics": len(metrics)}


def main(argv=None) -> int:
    outcome = check_gate()
    print(f"Evidence gate: {outcome.get('runs', 0)} run record(s), {outcome.get('metrics', 0)} metrics record(s)")
    for note in outcome["notes"]:
        print("  note:", note)
    for problem in outcome["problems"]:
        print("  FAIL:", problem)
    print("RESULT:", "FAIL" if outcome["problems"] else "PASS")
    return 1 if outcome["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
