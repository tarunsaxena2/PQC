"""
week2_precision.py - Week 2, Day 3: measure the Python precision again, with the same method as evaluate.py.

    python tools/week2_precision.py fetch [--with-large]   shallow-clone the pinned Python corpus repos (git + internet)
    python tools/week2_precision.py sample [--seed N]      scan them like the website does and write a NEW labelling sheet
    python tools/week2_precision.py score                  precision of the labelled sheet, next to the old number

Same method as the first sample (evaluate.py): findings in test/benchmark code and non-Python files are not sampled,
the sample is spread round-robin over the repos so one noisy repo cannot fill it, and unsure rows are reported, not hidden.
New: the scan uses the website's options (backend/scan_options.py: Day 1 and Day 2 filters ON), and no (repo, file, line)
of the first sample is drawn again, so the two samples are independent. Repos are only read as text, never executed.

The labels in the sheet say who wrote them (`labeler`). If an AI wrote them, the report has to say so
(docs/python_precision_v2.md does); a human review of the sheet is still needed before the number is quoted as final.
"""
import argparse
import csv
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import evaluate as ev  # noqa: E402
from backend.scan_options import web_scan_options  # noqa: E402
from src.scanner import scan  # noqa: E402

OLD_SHEET = os.path.join(ev.LABELS_DIR, "precision_python.csv")
NEW_SHEET = os.path.join(ev.LABELS_DIR, "precision_python_v2.csv")
LARGE = {"cpython"}
FIELDS = ev.PRECISION_FIELDS            # the sheet has a `labeler` column: it records who wrote each label


def python_repos(corpus, with_large):
    return [r for r in corpus["repos"] if r["language"] == "python" and (with_large or r["name"] not in LARGE)]


def cmd_fetch(corpus, with_large=False):
    for entry in python_repos(corpus, with_large):
        target = ev.repo_dir(entry)
        if os.path.isdir(os.path.join(target, ".git")):
            print("have  ", entry["name"])
            continue
        os.makedirs(target, exist_ok=True)
        steps = [["git", "init", "-q"], ["git", "remote", "add", "origin", entry["url"]],
                 ["git", "fetch", "-q", "--depth", "1", "origin", entry["sha"]], ["git", "checkout", "-q", "FETCH_HEAD"]]
        for step in steps:
            subprocess.run(step, cwd=target, check=True, timeout=900)
        print("cloned", entry["name"], entry["sha"][:10])


def _old_keys():
    with open(OLD_SHEET, encoding="utf-8", newline="") as fh:
        return {(r["repo"], r["file"], int(r["line"])) for r in csv.DictReader(fh)}


def cmd_sample(corpus, seed, with_large=False):
    old = _old_keys()
    per_repo, dirs = {}, {}
    for entry in python_repos(corpus, with_large):
        target = ev.repo_dir(entry)
        if not os.path.isdir(target):
            print("  WARNING %s is not fetched" % entry["name"])
            continue
        result = scan(target, web_scan_options())
        per_repo[entry["name"]] = [f for f in result.findings if ev.is_sampleable(f, "python")
                                   and (entry["name"], f["file"], f["line"]) not in old]
        dirs[entry["name"]] = target
        print("  %-14s %5d findings to draw from" % (entry["name"], len(per_repo[entry["name"]])))
    picked = ev.sample_findings(per_repo, seed=seed)
    with open(NEW_SHEET, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        for i, (name, fd) in enumerate(picked, 1):
            w.writerow({"id": "PY2-%03d" % i, "repo": name, "file": fd["file"], "line": fd["line"], "language": "python",
                        "primitive": fd["primitive"], "pattern_id": fd["pattern_id"], "snippet": (fd.get("snippet") or "")[:200],
                        "context": ev._context(dirs[name], fd["file"], fd["line"])})
    print("wrote %d rows to %s (seed %d)" % (len(picked), NEW_SHEET, seed))


def cmd_score():
    out = {}
    for label, path in (("first sample", OLD_SHEET), ("second sample", NEW_SHEET)):
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8", newline="") as fh:
            res = ev.score_precision(list(csv.DictReader(fh)))["python"]
        lo, hi = res["ci95"]
        out[label] = res
        p = "n/a" if res["precision"] is None else "%.1f%%" % (100 * res["precision"])
        print("%-14s sampled %2d, judged %2d, real %2d, precision %s (95%% CI %.0f-%.0f%%), unsure/blank %d"
              % (label, res["sampled"], res["judged"], res["real"], p, 100 * lo, 100 * hi, res["unlabelled_or_unsure"]))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("fetch", "sample", "score"))
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--with-large", action="store_true", help="include cpython (a large clone)")
    args = ap.parse_args(argv)
    with open(ev.CORPUS_PATH, encoding="utf-8") as fh:
        corpus = json.load(fh)
    if args.command == "fetch":
        cmd_fetch(corpus, args.with_large)
    elif args.command == "sample":
        cmd_sample(corpus, args.seed, args.with_large)
    else:
        cmd_score()


if __name__ == "__main__":
    main()
