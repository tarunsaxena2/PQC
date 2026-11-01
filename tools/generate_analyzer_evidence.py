"""tools/generate_analyzer_evidence.py - make the analyzer's Shor evidence records (Week 4, Day 2).

Runs the analyzer's Shor stage (stego_analyzer/quantum_stage.py) on a few toy RSA instances on the Aer simulator and saves
every run as an evidence record in data/quantum_runs.json. Then runs the evidence gate.

    python tools/generate_analyzer_evidence.py            # N = 15 and 21 (about 1 to 3 minutes)
    python tools/generate_analyzer_evidence.py --with-35  # also N = 35 (slow, time it first)
    python tools/generate_analyzer_evidence.py --dry-run  # only print the plan

COMMIT YOUR CODE FIRST. The evidence gate fails a record made on uncommitted code, and this script refuses to run on a dirty
tree (use --allow-dirty only to try it out; do not commit records made that way).
Every result is Aer simulator, toy size.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src import evidence  # noqa: E402
from stego_analyzer import quantum_stage as qs  # noqa: E402

# (N, public exponent e, plaintext m). Different N and different e on purpose: the gate wants "change the question".
INSTANCES = [(15, 3, 2), (15, 5, 7), (21, 5, 4)]
EXTRA = [(35, 5, 3)]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--with-35", action="store_true", help="also run N = 35 (slow)")
    ap.add_argument("--dry-run", action="store_true", help="print the plan and stop")
    ap.add_argument("--allow-dirty", action="store_true", help="run even with uncommitted code (do not commit the records)")
    ap.add_argument("--out", type=Path, default=evidence.RUNS_PATH, help="evidence file (default data/quantum_runs.json)")
    args = ap.parse_args(argv)

    plan = INSTANCES + (EXTRA if args.with_35 else [])
    print("Plan (Aer simulator, toy size):")
    for n, e, m in plan:
        print(f"  N = {n:<3} e = {e}  message = {m}  ciphertext = {pow(m, e, n)}")
    if args.dry_run:
        return 0

    state = evidence.code_version(ROOT)
    if state.get("dirty") is not False and not args.allow_dirty:
        print(f"Code state is {state}. Commit your changes first (the gate rejects records made on uncommitted code), "
              "or pass --allow-dirty to try it out.")
        return 2

    failures = 0
    for n, e, m in plan:
        out = qs.attack_toy_rsa(n, e, pow(m, e, n), save_to=args.out)
        ok = out["state"] == qs.BROKEN and out["plaintext"] == m
        failures += not ok
        print(f"N = {n:<3} e = {e}: {out['state']:<14} factors {out['factors']}  plaintext {out['plaintext']}  "
              f"runs {len(out['evidence_ids'])}  {'OK' if ok else 'NOT RECOVERED (Shor is probabilistic: run again)'}")

    gate = subprocess.run([sys.executable, "-m", "src.evidence_gate"], cwd=ROOT)
    return 1 if failures or gate.returncode else 0


if __name__ == "__main__":
    raise SystemExit(main())
