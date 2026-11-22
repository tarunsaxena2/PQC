"""
run_analyzer_testset.py - run the stego analyzer on the labelled test set and compare every answer with its label (Week 4, Day 4).

For each image the analyzer is run WITH the public key (RSA cases) and checked on: status, method, cipher kind, damaged flag, exact
modulus bits and the error reason. RSA images are also run WITHOUT the key: the kind must still be found and the true block width
must be among the candidate modulus sizes. With --shor the two toy-key images are also attacked with the real Shor circuit
(the project's quantum stage, Aer simulator, toy size; slow); no evidence records are written.

The result is written to outputs/analyzer_testset_results.json and .md; every number in them is computed here, none is typed.

Usage (repo root):  python extras/run_analyzer_testset.py [--testset outputs/analyzer_testset] [--shor]
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from stego_analyzer import pipeline  # noqa: E402


def answer(report: dict) -> dict:
    method = report["method"]["name"] if report.get("method") else "none"
    cipher = report.get("cipher")
    return {"status": report["status"], "method": method, "cipher_kind": cipher["kind"] if cipher else None,
            "modulus_bits": cipher["modulus_bits"] if cipher else None,
            "damaged": bool(report["method"]["damaged"]) if report.get("method") else False,
            "error": report["error"]["reason"] if report.get("error") else None}


def check_case(case: dict, folder: Path, shor: bool = False, bases: int = 3) -> dict:
    path = folder / case["file"]
    exp = case["expected"]
    key = tuple(case["public_key"]) if case.get("public_key") else None
    report = pipeline.analyze(path, key)
    got = answer(report)
    problems = [f"{field}: expected {exp[field]!r}, got {got[field]!r}" for field in exp if got[field] != exp[field]]
    row = {"name": case["name"], "group": case["group"], "ok": not problems, "problems": problems, "got": got}
    if key and exp["cipher_kind"] == "rsa_blocks":
        nokey = pipeline.analyze(path, None)
        cand = (nokey.get("cipher") or {}).get("modulus_bits_candidates", [])
        true_bits = exp["modulus_bits"]
        row["without_key"] = {"kind": (nokey.get("cipher") or {}).get("kind"), "candidates": cand,
                              "true_size_among_candidates": any(true_bits <= c < true_bits + 8 for c in cand)}
        row["without_key"]["ok"] = row["without_key"]["kind"] == "rsa_blocks" and row["without_key"]["true_size_among_candidates"]
    if shor and case.get("toy"):
        q = pipeline.analyze(path, key, shor=True, max_bases=bases)["quantum"]
        row["shor"] = {"status": q["status"], "label": q.get("label"), "factors": q.get("factors"), "attempts": q.get("attempts"),
                       "message": q.get("message"), "ok": q["status"] == "run" and q.get("message") == case["message"]}
    return row


def run(folder: Path, shor=False, bases=3) -> dict:
    cases = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    rows = [check_case(c, folder, shor, bases) for c in cases]
    groups = {}
    for r in rows:
        g = groups.setdefault(r["group"], [0, 0])
        g[0] += r["ok"]
        g[1] += 1
    nokey = [r for r in rows if "without_key" in r]
    shor_rows = [r for r in rows if "shor" in r]
    return {"cases": len(rows), "correct": sum(r["ok"] for r in rows), "by_group": {k: {"correct": a, "total": b} for k, (a, b) in groups.items()},
            "without_key": {"correct": sum(r["without_key"]["ok"] for r in nokey), "total": len(nokey)},
            "shor": {"correct": sum(r["shor"]["ok"] for r in shor_rows), "total": len(shor_rows)} if shor else None,
            "rows": rows}


def write_md(result: dict, path: Path) -> None:
    lines = ["# Stego analyzer on the labelled test set", "",
             f"Cases correct with the public key given: **{result['correct']} of {result['cases']}**.", ""]
    lines += [f"- {g}: {v['correct']} of {v['total']}" for g, v in result["by_group"].items()]
    nk = result["without_key"]
    lines += ["", f"RSA images without the key (kind found and true size among the candidates): {nk['correct']} of {nk['total']}."]
    if result["shor"]:
        lines.append(f"Toy-key images attacked with the real Shor circuit (Aer simulator, toy size): {result['shor']['correct']} of {result['shor']['total']} recovered the message.")
    lines += ["", "| case | group | ok | analyzer said | problems |", "|---|---|---|---|---|"]
    for r in result["rows"]:
        g = r["got"]
        said = f"{g['method']}, {g['cipher_kind']}" + (f", {g['modulus_bits']} bits" if g["modulus_bits"] else "") + (", damaged" if g["damaged"] else "") + (f", error {g['error']}" if g["error"] else "")
        lines.append(f"| {r['name']} | {r['group']} | {'yes' if r['ok'] else 'NO'} | {said} | {'; '.join(r['problems'])} |")
    lines += ["", "Limits: synthetic covers; the images are made by our own tools; a result of 'nothing recognised' does not prove an image is clean."]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--testset", default="outputs/analyzer_testset")
    ap.add_argument("--shor", action="store_true", help="also attack the toy-key images with the real Shor circuit (slow: tens of seconds per toy key)")
    ap.add_argument("--bases", type=int, default=3)
    ap.add_argument("--out", default="outputs/analyzer_testset_results")
    args = ap.parse_args()
    folder = Path(args.testset)
    if not (folder / "manifest.json").exists():
        from make_analyzer_testset import generate
        generate(folder)
        print(f"generated the test set in {folder}")
    result = run(folder, args.shor, args.bases)
    Path(args.out + ".json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    write_md(result, Path(args.out + ".md"))
    for r in result["rows"]:
        print(f"[{'ok ' if r['ok'] else 'BAD'}] {r['name']:<22} {r['got']['method']:<8} {str(r['got']['cipher_kind']):<13}"
              f" {r['got']['modulus_bits'] or '':<5} {'; '.join(r['problems'])}")
    print(f"\ncorrect with the key: {result['correct']} of {result['cases']}  {result['by_group']}")
    nk = result["without_key"]
    print(f"RSA without the key (kind + true size among candidates): {nk['correct']} of {nk['total']}")
    if result["shor"]:
        print(f"Shor (toy keys): {result['shor']['correct']} of {result['shor']['total']}")
    print(f"wrote {args.out}.json and .md")
    return 0 if result["correct"] == result["cases"] else 1


if __name__ == "__main__":
    sys.exit(main())
