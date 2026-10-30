"""risk_before_after.py - score the migrated configuration with the SAME engine (plan v3, Week 3 Day 5).

Every scored layer of each project is replaced by its post-quantum or symmetric counterpart, and scored with
src/risk_score.py. There is no second formula.

    encryption   ML-KEM-768 + AES-256-GCM with HKDF between them (FIPS 203)     f1 = nist_pqc, f4 = aead_or_oaep
    frame_key    256-bit random key, HKDF/HMAC-SHA-256 over all frames          f1 = grover (256 bits -> 128), f4 = aead_or_oaep
    integrity    the AES-256-GCM tag replaces CRC32                              f1 = grover (256 bits -> 128), f4 = aead_or_oaep

Our readings (provisional, plan v3 does not give them):
    - "aead_or_oaep" (F4 = 5) is the lowest construction-weakness level in the weights file; it is used for any sound keyed
      construction (an AEAD tag, a PRF with a random 256-bit key). It is not a claim that HMAC is an AEAD.
    - The exposure kind is unchanged: the video header scan still finds the data, so F6 stays "keyed_bypassable" for the video
      project and "keyless" for the image project. The score drops because F6 is gated by the layer's weakness.
    - A floor remains: F1 is 5 for ML-KEM and 10 for a Grover-weakened 256-bit key, and F5 is gated by F1.

    python -m src.risk_before_after                (reads outputs/risk_scores.json, writes outputs/risk_before_after.json)
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import risk_score as rs
from .evidence import code_version
from .risk_pipeline import GENERATED, LAYER_ORDER, OUT_PATH as SCORES_PATH, ROOT, write_scores

OUT_PATH = ROOT / "outputs" / "risk_before_after.json"
REPLACEMENT = {
    "encryption": ("ML-KEM-768 + AES-256-GCM, HKDF between them", {"f1_kind": "nist_pqc"}),
    "frame_key": ("256-bit random key, HKDF/HMAC-SHA-256 over all frames", {"f1_kind": "grover", "effective_bits": rs.grover_effective_bits(256)}),
    "integrity": ("AES-256-GCM tag instead of CRC32", {"f1_kind": "grover", "effective_bits": rs.grover_effective_bits(256)}),
}


def after_inputs(layer_name: str, before_inputs: dict) -> dict:
    """Inputs of a layer after migration; the exposure kind is kept."""
    _, f1 = REPLACEMENT[layer_name]
    return {**f1, "f4_level": "aead_or_oaep", "f6_kind": before_inputs["f6_kind"]}


def compute(scores: dict, w: dict | None = None) -> dict:
    """Before and after, per layer and per project, from the result of risk_pipeline.run()."""
    w = w if w is not None else rs.load_weights()
    assumptions = scores.get("assumptions", w["assumptions"])
    projects = []
    for project in scores["projects"]:
        layers, before_results, after_results = {}, [], []
        for name in LAYER_ORDER:
            layer = project["layers"][name]
            if layer.get("status") != "scored":
                continue
            inputs = {k: v for k, v in layer["inputs"].items() if k != "assumptions"}
            after = rs.score_layer(after_inputs(name, inputs), assumptions, w)
            before = {k: layer[k] for k in ("quantum", "classical", "overall", "band")}
            layers[name] = {"replacement": REPLACEMENT[name][0], "before": before,
                            "after": {k: after[k] for k in ("quantum", "classical", "overall", "band")},
                            "after_factors": after["factors"], "drop": before["overall"] - after["overall"]}
            before_results.append(before)
            after_results.append(after)
        if not layers:
            continue
        b, a = rs.score_project(before_results, w), rs.score_project(after_results, w)
        projects.append({"project": project["project"], "layers": layers, "before": b, "after": a,
                         "drop": b["overall"] - a["overall"], "partial": project.get("partial", False)})
    return {"schema_version": 1, "generated_by": "src/risk_before_after.py",
            "code": code_version(ROOT, GENERATED + ("outputs/risk_before_after.json", "outputs/risk_sensitivity.json")),
            "weights_version": w["version"], "assumptions": assumptions,
            "label": "Same engine, provisional assumptions. The migrated layers are scored, not measured on running prototypes; a floor remains because F1 is 5 to 10 after migration.",
            "projects": projects}


def format_report(result: dict) -> str:
    lines = [f"Before and after  weights {result['weights_version']}  code {result['code']['commit']}", result["label"]]
    for project in result["projects"]:
        lines += ["", project["project"]]
        for name, layer in project["layers"].items():
            lines.append(f"  {name:<11} {layer['before']['overall']:5.1f} {layer['before']['band']:<8} -> {layer['after']['overall']:5.1f} "
                         f"{layer['after']['band']:<8} drop {layer['drop']:5.1f}   ({layer['replacement']})")
        lines.append(f"  project     {project['before']['overall']:5.1f} {project['before']['band']:<8} -> {project['after']['overall']:5.1f} "
                     f"{project['after']['band']:<8} drop {project['drop']:5.1f}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Score the migrated configuration with the same engine")
    parser.add_argument("--scores", type=Path, default=SCORES_PATH)
    parser.add_argument("--out", type=Path, default=OUT_PATH)
    parser.add_argument("--no-save", action="store_true")
    args = parser.parse_args(argv)
    result = compute(json.loads(args.scores.read_text(encoding="utf-8")))
    print(format_report(result))
    if args.no_save:
        print("\nnot saved (--no-save)")
    else:
        print("\nsaved to", write_scores(result, args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
