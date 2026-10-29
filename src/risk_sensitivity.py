"""risk_sensitivity.py - how much do the scores move when the weights move? (plan v3 section 4)

For the encryption layer of each project, before and after migration to ML-KEM-768 + AES-256-GCM:

    one at a time   each weight changed by +20 % and -20 % (the others kept, the group re-scaled to add up to 1)
    random          N draws where every weight is multiplied by a random number between 0.8 and 1.2, then re-scaled
    over Z          every case is scored at Z = 5, 10, 20 (the assumptions X and Y stay as they are)

Reported per case: base score, lowest and highest score, and whether the band changes. Reported per ranking
(image before > video before, image before > image after, video before > video after): the share of weight sets
and Z values for which it holds. A ranking is "stable" when it holds in all of them.

    python -m src.risk_sensitivity               (reads outputs/risk_scores.json, writes outputs/risk_sensitivity.json)
    python -m src.risk_sensitivity --no-save --draws 2000

This changes the weights only, not the thresholds, the factor definitions or X, Y, Z (Z is shown as three scenarios).
The draws use a fixed seed (src/quantum_env.derive_seed), so the result can be repeated exactly.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

import numpy as np

from . import risk_score as rs
from .evidence import code_version
from .quantum_env import derive_seed
from .risk_pipeline import GENERATED, OUT_PATH as SCORES_PATH, ROOT

OUT_PATH = ROOT / "outputs" / "risk_sensitivity.json"
GROUPS = ("quantum", "classical", "overall")
DELTA = 0.20
DEFAULT_DRAWS = 1000
RANKINGS = (("image_before", "video_before"), ("image_before", "image_after"), ("video_before", "video_after"))
SEED_LABEL = "risk_sensitivity_v0.1"


def migrated(layer: dict) -> dict:
    """The same layer after migration to ML-KEM-768 + AES-256-GCM (exposure kind unchanged)."""
    return {"f1_kind": "nist_pqc", "f4_level": "aead_or_oaep", "f6_kind": layer["f6_kind"]}


def configs_from_scores(scores: dict) -> dict:
    """The four cases, from the layer inputs stored in outputs/risk_scores.json."""
    cases = {}
    for project in scores["projects"]:
        layer = project["layers"]["encryption"]
        if layer.get("status") != "scored":
            continue
        key = "image" if "part1" in project["project"] else "video"
        inputs = {k: v for k, v in layer["inputs"].items() if k != "assumptions"}
        cases[f"{key}_before"], cases[f"{key}_after"] = inputs, migrated(inputs)
    return cases


def _rescale(weights: dict) -> dict:
    total = sum(weights.values())
    return {name: value / total for name, value in weights.items()}


def one_at_a_time(w: dict, delta: float = DELTA):
    """Yield (label, weights) with a single weight changed by +delta and by -delta."""
    for group in GROUPS:
        for name in w[group]:
            for sign in (+1, -1):
                changed = copy.deepcopy(w)
                changed[group][name] *= 1 + sign * delta
                changed[group] = _rescale(changed[group])
                yield f"{group}.{name} {'+' if sign > 0 else '-'}{int(delta * 100)}%", changed


def random_weights(w: dict, draws: int, delta: float = DELTA, seed_label: str = SEED_LABEL):
    """Yield `draws` weight sets, each weight multiplied by a random number in [1 - delta, 1 + delta]."""
    rng = np.random.default_rng(derive_seed(seed_label))
    for _ in range(draws):
        changed = copy.deepcopy(w)
        for group in GROUPS:
            for name in changed[group]:
                changed[group][name] *= rng.uniform(1 - delta, 1 + delta)
            changed[group] = _rescale(changed[group])
        yield changed


def analyse(cases: dict, w: dict | None = None, assumptions: dict | None = None, draws: int = DEFAULT_DRAWS,
            delta: float = DELTA) -> dict:
    """Score every case over every weight set and every Z; summarise ranges and ranking stability."""
    w = w if w is not None else rs.load_weights()
    base = dict(assumptions or w["assumptions"])
    zs = list(base.get("Z_scenarios", [5, 10, 20]))
    variants = [("base", w)] + list(one_at_a_time(w, delta)) + [(f"draw {i}", ww) for i, ww in enumerate(random_weights(w, draws, delta))]
    for _, weights in variants:
        rs.validate_weights(weights)

    table = {}                                    # (case, z) -> list of overall scores, same order as variants
    bands = {}
    for name, layer in cases.items():
        for z in zs:
            results = [rs.score_layer(layer, {**base, "Z": z}, weights) for _, weights in variants]
            table[(name, z)] = [r["overall"] for r in results]
            bands[(name, z)] = {r["band"] for r in results}

    ranges = {}
    for name in cases:
        ranges[name] = [{"Z": z, "base": table[(name, z)][0], "min": min(table[(name, z)]), "max": max(table[(name, z)]),
                         "bands_seen": sorted(bands[(name, z)]), "band_changes": len(bands[(name, z)]) > 1} for z in zs]
    rankings = []
    for high, low in RANKINGS:
        if high not in cases or low not in cases:
            continue
        held = total = 0
        for z in zs:
            for a, b in zip(table[(high, z)], table[(low, z)]):
                total += 1
                held += a > b
        rankings.append({"ranking": f"{high} > {low}", "held": held, "of": total, "stable": held == total})
    return {"cases": cases, "ranges": ranges, "rankings": rankings, "weight_sets": len(variants),
            "one_at_a_time": len(variants) - 1 - draws, "random_draws": draws, "delta": delta, "Z_scenarios": zs}


def run(scores: dict, draws: int = DEFAULT_DRAWS) -> dict:
    """Full result with the labels a report needs."""
    w = rs.load_weights()
    result = analyse(configs_from_scores(scores), w, scores.get("assumptions"), draws)
    return {"schema_version": 1, "generated_by": "src/risk_sensitivity.py", "code": code_version(ROOT, GENERATED + ("outputs/risk_sensitivity.json",)),
            "weights_version": w["version"], "assumptions": scores.get("assumptions", w["assumptions"]),
            "seed_label": SEED_LABEL, "seed": derive_seed(SEED_LABEL),
            "limits": "Only the weights change. Thresholds, factor definitions and X, Y are not varied; Z is shown as 5, 10, 20. "
                      "Only the encryption layer (L1) is varied; the frame-key and integrity layers are not in the sensitivity study.", **result}


def format_report(result: dict) -> str:
    lines = [f"Sensitivity  weights {result['weights_version']}  code {result['code']['commit']}  "
             f"{result['weight_sets']} weight sets (1 base, {result['one_at_a_time']} one-at-a-time +/-{int(result['delta'] * 100)}%, "
             f"{result['random_draws']} random draws), Z = {result['Z_scenarios']}",
             "Overall % per case (Z, base, min .. max, bands seen):"]
    for name, rows in result["ranges"].items():
        for r in rows:
            lines.append(f"  {name:<13} Z={r['Z']:<3} base {r['base']:5.1f}  range {r['min']:5.1f} .. {r['max']:5.1f}  "
                         f"{'/'.join(r['bands_seen'])}{'  <- band changes' if r['band_changes'] else ''}")
    lines.append("Rankings:")
    for r in result["rankings"]:
        lines.append(f"  {r['ranking']:<32} holds in {r['held']} of {r['of']}  {'STABLE' if r['stable'] else 'NOT STABLE'}")
    lines.append(result["limits"])
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Sensitivity of the risk score to its weights")
    parser.add_argument("--scores", type=Path, default=SCORES_PATH)
    parser.add_argument("--out", type=Path, default=OUT_PATH)
    parser.add_argument("--draws", type=int, default=DEFAULT_DRAWS)
    parser.add_argument("--no-save", action="store_true")
    args = parser.parse_args(argv)
    result = run(json.loads(args.scores.read_text(encoding="utf-8")), args.draws)
    print(format_report(result))
    if args.no_save:
        print("\nnot saved (--no-save)")
    else:
        from .risk_pipeline import write_scores
        print("\nsaved to", write_scores(result, args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
