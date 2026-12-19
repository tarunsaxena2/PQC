"""
week2_recall.py - Week 2, Day 4: measure recall against data/ground_truth.yaml.

    python tools/week2_recall.py              scan data/recall_samples/python/ like the website does and print the recall
    python tools/week2_recall.py --write-doc  also write docs/recall_python.md

recall = found / expected. An expected usage counts as found when the scanner reports a finding in the same file within
+-TOLERANCE lines (the rule evaluate.py uses); the stricter reading also needs the right algorithm family. Findings that
are not in the ground truth are NOT counted against recall; the file named in `negatives` must give no finding at all.

The ground truth is synthetic and was written by an AI (see the note inside the yaml): it measures what the scanner can
do on known patterns, including a few hard ones, not how it does on the wild. Do not tune the detector on this file
and then quote the number: add new samples first.
"""
import argparse
import os
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from backend.scan_options import web_scan_options  # noqa: E402
from src.scanner import scan  # noqa: E402

TRUTH = os.path.join(ROOT, "data", "ground_truth.yaml")
SAMPLES = os.path.join(ROOT, "data", "recall_samples", "python")
DOC = os.path.join(ROOT, "docs", "recall_python.md")
TOLERANCE = 2
NEGATIVES = ("negatives.py",)

# the first word of an expected usage -> the engine primitives that count as the right family
FAMILY = {"RSA": {"RSA"}, "ECC": {"ECC"}, "DH": {"DH"}, "DSA": {"DSA"}, "AES": {"AES"}, "DES": {"DES", "3DES"}, "RC4": {"RC4"},
          "SHA1": {"SHA", "SHA1", "SHA-1"}, "MD5": {"MD5", "SHA"}, "SHA256": {"SHA", "SHA256"}}


def load_truth(path=TRUTH):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def measure(truth, findings, tolerance=TOLERANCE):
    """Returns {"expected", "found", "found_strict", "missed": [...], "by_family": {...}}."""
    by_file = {}
    for f in findings:
        by_file.setdefault(f["file"], []).append(f)
    out = {"expected": 0, "found": 0, "found_strict": 0, "missed": [], "by_family": {}}
    for sample in truth["samples"]:
        for item in sample["expected"]:
            family = item["what"].split()[0].upper()
            near = [f for f in by_file.get(sample["file"], []) if abs(f["line"] - item["line"]) <= tolerance]
            ok = bool(near)
            strict = ok and any(f["primitive"].upper() in FAMILY.get(family, {f["primitive"].upper()}) for f in near)
            row = out["by_family"].setdefault(family, [0, 0])
            row[1] += 1
            out["expected"] += 1
            out["found"] += ok
            out["found_strict"] += strict
            row[0] += ok
            if not ok:
                out["missed"].append({"file": sample["file"], "line": item["line"], "what": item["what"]})
    return out


def scan_samples(samples=SAMPLES):
    result = scan(samples, web_scan_options())
    return result.findings


def render(res, extra, total_findings):
    pct = lambda a, b: "n/a" if not b else "%.1f%%" % (100.0 * a / b)  # noqa: E731
    lines = ["# Python recall on the synthetic ground truth (Week 2, Day 4)", "",
             "Ground truth: `data/ground_truth.yaml`, written by Claude (AI), not by the scanner authors. Samples: "
             "`data/recall_samples/python/`. Scan options: the website's (`backend/scan_options.py`). "
             "Reproduce with `python tools/week2_recall.py`.", "",
             "| Measure | Result |", "|---|---|",
             "| Expected usages | %d |" % res["expected"],
             "| Found (same file, within %d lines) | %d |" % (TOLERANCE, res["found"]),
             "| **Recall** | **%s** |" % pct(res["found"], res["expected"]),
             "| Recall, also requiring the right algorithm family | %s (%d of %d) |" % (pct(res["found_strict"], res["expected"]), res["found_strict"], res["expected"]),
             "| Findings in the clean file (`negatives.py`) | %d (should be 0) |" % extra["negatives"],
             "| All findings in the samples | %d (extras are not counted against recall) |" % total_findings, "",
             "## By algorithm", "", "| Family | Found | Expected |", "|---|---|---|"]
    lines += ["| %s | %d | %d |" % (k, v[0], v[1]) for k, v in sorted(res["by_family"].items())]
    lines += ["", "## Missed", ""]
    lines += ["- `%s:%d` %s" % (m["file"], m["line"], m["what"]) for m in res["missed"]] or ["- none"]
    lines += ["", "## Reading this number", "",
              "- The samples are small and synthetic, so the number says what the scanner does on known patterns and on a few hard "
              "ones. It is not a claim about real projects. Real-repo recall needs hand annotation (`evaluate.py sample`).",
              "- The Week 5 detector rules (`src/py_api_rules.py`) were written after reading this file's misses, so this is a development number, not an unseen-code estimate. For that see `docs/recall_heldout.md` (three later sets, measured before and after each round of rules).", ""]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write-doc", action="store_true")
    args = ap.parse_args(argv)
    findings = scan_samples()
    res = measure(load_truth(), findings)
    extra = {"negatives": sum(1 for f in findings if f["file"] in NEGATIVES)}
    text = render(res, extra, len(findings))
    print(text)
    if args.write_doc:
        with open(DOC, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        print("wrote", DOC)
    return res


if __name__ == "__main__":
    main()
