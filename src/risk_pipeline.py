"""risk_pipeline.py - score the two projects from the scanner findings (Phase 2, Week 1, Day 5).

    findings.json + manual facts + risk_layer_facts.json  ->  layers  ->  risk_score  ->  outputs/risk_scores.json

    python -m src.risk_pipeline --project image|video|both     (writes outputs/risk_scores.json)
    python -m src.risk_pipeline --project both --no-save       (prints only)

How the inputs of a layer are found (docs/risk_model.md, section 7)
-------------------------------------------------------------------
    encryption (L1)   modulus size : confirmed sizes of the project's RSA findings, after the confirmed
                                     size_overrides of data/manual_facts.json. Default-only sizes are ignored.
                                     If several sizes are in use, the layer is scored at each and the WORST (highest
                                     overall) is the layer result.
                      padding      : a NO_PADDING flag on a finding, or the project fact "none (textbook RSA)".
                      exposure     : f6_kind from data/risk_layer_facts.json.
    frame_key (L2), integrity (L3): taken from data/risk_layer_facts.json: not_present, or pending (set in Week 3).

A layer whose inputs are not known is reported as "not_scored" with the reason; nothing is guessed. A project with a
layer that is pending is marked partial.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import tempfile
from pathlib import Path

from . import layers as layer_map
from . import risk_score as rs
from .evidence import code_version
from .quantum_mapper import apply_overrides

ROOT = Path(__file__).resolve().parents[1]
FINDINGS_PATH = ROOT / "outputs" / "findings.json"
FACTS_PATH = ROOT / "data" / "manual_facts.json"
LAYER_FACTS_PATH = ROOT / "data" / "risk_layer_facts.json"
OUT_PATH = ROOT / "outputs" / "risk_scores.json"
PROJECTS = {"image": "Final-Year-project-part1", "video": "Secure-Video-Steganography"}
GENERATED = ("outputs/risk_scores.json", "data/quantum_runs.json", "data/quantum_diagrams")
LAYER_ORDER = ("encryption", "frame_key", "integrity")
SCHEMA_VERSION = 1


# ----------------------------------------------------------------------------- loading
def _read(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_findings(path: Path | str = FINDINGS_PATH) -> tuple:
    """Return (findings list, scanner_version) from a findings.json file."""
    data = _read(path)
    if isinstance(data, list):
        return data, None
    return data["findings"], data.get("scanner_version")


# ----------------------------------------------------------------------------- one layer
def _rsa_findings(findings: list) -> list:
    return [f for f in findings if str(f.get("primitive", "")).upper() == "RSA"]


def _padding_level(project: str, findings: list, facts: dict):
    """f4 level for textbook RSA, or None if the padding is not known."""
    if any("NO_PADDING" in (f.get("flags") or []) for f in findings):
        return "no_padding_deterministic"
    status = str(facts.get("projects", {}).get(project, {}).get("padding", {}).get("status", "")).lower()
    return "no_padding_deterministic" if status.startswith("none") else None


def _confirmed_sizes(findings: list) -> dict:
    """{modulus_bits: number of findings} for sizes that are known and not default-only."""
    sizes: dict = {}
    for f in findings:
        bits = f.get("modulus_bits")
        if bits and not f.get("is_default"):
            sizes[bits] = sizes.get(bits, 0) + 1
    return dict(sorted(sizes.items()))


def _scored(layer_input: dict, assumptions: dict, w: dict) -> dict:
    s = rs.score_layer(layer_input, assumptions, w)
    return {"quantum": s["quantum"], "classical": s["classical"], "overall": s["overall"], "band": s["band"],
            "factors": s["factors"]}


def score_encryption(project: str, findings: list, facts: dict, layer_facts: dict, assumptions: dict, w: dict) -> dict:
    """Score L1 of one project, or explain why it cannot be scored."""
    rsa = _rsa_findings(findings)
    if not rsa:
        return {"status": "not_scored", "reason": "no RSA finding in this layer"}
    sizes = _confirmed_sizes(rsa)
    if not sizes:
        return {"status": "not_scored", "reason": "no confirmed modulus size (default-only or unknown sizes are not used)"}
    padding = _padding_level(project, rsa, facts)
    if padding is None:
        return {"status": "not_scored", "reason": "padding is not known (no NO_PADDING flag and no project fact)"}
    f6_kind = layer_facts["f6_kind"]

    def layer(bits):
        return {"f1_kind": "shor", "modulus_bits": bits, "f4_level": padding, "f6_kind": f6_kind}

    considered = [{"modulus_bits": bits, "findings": n, **_scored(layer(bits), assumptions, w)} for bits, n in sizes.items()]
    worst = max(considered, key=lambda c: c["overall"])
    result = {
        "status": "scored", "inputs": {**layer(worst["modulus_bits"]), "assumptions": dict(assumptions)},
        "modulus_bits_used": worst["modulus_bits"], "rule": "worst case among the confirmed sizes in use",
        "sizes_considered": considered, "findings_in_layer": len(findings),
        "quantum": worst["quantum"], "classical": worst["classical"], "overall": worst["overall"],
        "band": worst["band"], "factors": worst["factors"],
        "z_scenarios": [{"Z": r["Z"], "quantum": r["quantum"], "classical": r["classical"], "overall": r["overall"],
                         "band": r["band"]} for r in rs.score_over_z(layer(worst["modulus_bits"]), None, assumptions, w)],
    }
    scenarios = layer_facts.get("size_scenarios")
    if scenarios:
        result["size_scenarios"] = [{"modulus_bits": bits, **_scored(layer(bits), assumptions, w)} for bits in scenarios]
    return result


def score_declared(info: dict, findings_in_layer: int, assumptions: dict, w: dict) -> dict:
    """Score a layer whose inputs are written in data/risk_layer_facts.json (no size or padding to read from findings)."""
    layer = {"f1_kind": info["f1_kind"], "f4_level": info["f4_level"], "f6_kind": info["f6_kind"]}
    if "effective_bits" in info:
        layer["effective_bits"] = info["effective_bits"]
    return {
        "status": "scored", "inputs": {**layer, "assumptions": dict(assumptions)},
        "declared_not_scanned": bool(info.get("declared_not_scanned")), "provisional_inputs": bool(info.get("provisional")),
        "rationale": info.get("rationale"), "source": info.get("source"), "findings_in_layer": findings_in_layer,
        **_scored(layer, assumptions, w),
        "z_scenarios": [{"Z": r["Z"], "quantum": r["quantum"], "classical": r["classical"], "overall": r["overall"],
                         "band": r["band"]} for r in rs.score_over_z(layer, None, assumptions, w)],
    }


# ----------------------------------------------------------------------------- one project
def score_project_layers(project: str, findings: list, facts: dict, all_layer_facts: dict, assumptions: dict,
                         w: dict) -> dict:
    """Score every layer of one project that can be scored; the others are listed with their status."""
    mine = [f for f in findings if f.get("project") == project]
    groups = layer_map.by_layer(mine)
    layer_facts = all_layer_facts["projects"][project]
    layers, not_scored = {}, {}
    for name in LAYER_ORDER:
        if name == "encryption":
            layers[name] = score_encryption(project, groups[name], facts, layer_facts["encryption"], assumptions, w)
        elif layer_facts[name].get("status") == "present":
            layers[name] = score_declared(layer_facts[name], len(groups[name]), assumptions, w)
        else:
            info = layer_facts[name]
            layers[name] = {"status": info["status"], "reason": info.get("reason") or info.get("source"),
                            "findings_in_layer": len(groups[name])}
        if layers[name]["status"] != "scored":
            not_scored[name] = layers[name]["status"] if layers[name]["status"] != "not_scored" else layers[name]["reason"]
    scored = [layers[n] for n in LAYER_ORDER if layers[n]["status"] == "scored"]
    pending = [n for n in LAYER_ORDER if layers[n]["status"] in ("pending", "not_scored")]
    return {
        "project": project, "layers": layers, "layers_scored": [n for n in LAYER_ORDER if layers[n]["status"] == "scored"],
        "layers_not_scored": not_scored, "partial": bool(pending),
        "project_score": rs.score_project(scored, w) if scored else None,
        "unassigned_findings": len(groups[layer_map.UNASSIGNED]),
    }


def run(projects: list, findings: list, facts: dict, layer_facts: dict, assumptions: dict | None = None,
        w: dict | None = None, scanner_version: str | None = None) -> dict:
    """Score the given project names. Inputs are not modified."""
    w = w if w is not None else rs.load_weights()
    assumptions = dict(assumptions or w["assumptions"])
    sized, override_report = apply_overrides(findings, facts.get("size_overrides", []))
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_by": "src/risk_pipeline.py",
        "code": code_version(ROOT, GENERATED),
        "weights_version": w["version"],
        "assumptions": assumptions,
        "scanner_version": scanner_version,
        "findings_total": len(findings),
        "size_overrides_applied": [r["id"] for r in override_report if r["confirmed"] and r["matched"]],
        "label": "Heuristic weighted score (0 to 100), not a probability. Assumptions are provisional until agreed with sir.",
        "projects": [score_project_layers(p, sized, facts, layer_facts, assumptions, w) for p in projects],
    }


# ----------------------------------------------------------------------------- output
def write_scores(result: dict, path: Path | str = OUT_PATH) -> Path:
    """Write the result as JSON (atomic)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(result, indent=1, ensure_ascii=False) + "\n"
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".risk_scores_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return path


def format_report(result: dict) -> str:
    """Plain-text summary of a result."""
    a = result["assumptions"]
    lines = [f"Risk score  weights {result['weights_version']}  code {result['code']['commit']}"
             f"{' (uncommitted changes)' if result['code']['dirty'] else ''}",
             f"Assumptions X={a['X']} Y={a['Y']} Z={a['Z']} ({a.get('status', 'no status')})",
             "A heuristic score, not a probability."]
    for proj in result["projects"]:
        lines += ["", proj["project"] + ("  [PARTIAL: some layers not scored]" if proj["partial"] else "")]
        for name in LAYER_ORDER:
            layer = proj["layers"][name]
            if layer["status"] == "scored":
                detail = (f"modulus {layer['modulus_bits_used']} bits, worst case of {len(layer['sizes_considered'])} size(s)"
                          if "modulus_bits_used" in layer else
                          "inputs from layer facts" + (", provisional" if layer.get("provisional_inputs") else "")
                          + (", declared (no scanner finding)" if layer.get("declared_not_scanned") else ""))
                lines.append(f"  {name:<11} quantum {layer['quantum']:5.1f}  classical {layer['classical']:5.1f}  "
                             f"overall {layer['overall']:5.1f}  {layer['band']:<8} ({detail})")
                lines.append("              Z = " + ", ".join(f"{z['Z']}: {z['overall']:.1f}" for z in layer["z_scenarios"]))
                if "size_scenarios" in layer:
                    lines.append("              sizes = " + ", ".join(f"{s['modulus_bits']}: {s['overall']:.1f}"
                                                                         for s in layer["size_scenarios"]))
            else:
                lines.append(f"  {name:<11} {layer['status']}: {layer.get('reason', '')}")
        ps = proj["project_score"]
        if ps:
            lines.append(f"  project     quantum {ps['quantum']:5.1f}  classical {ps['classical']:5.1f}  overall {ps['overall']:5.1f}  {ps['band']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Score the image and video projects (plan v3 risk score)")
    parser.add_argument("--project", choices=["image", "video", "both"], default="both")
    parser.add_argument("--findings", type=Path, default=FINDINGS_PATH)
    parser.add_argument("--out", type=Path, default=OUT_PATH)
    parser.add_argument("--no-save", action="store_true")
    args = parser.parse_args(argv)

    findings, scanner_version = load_findings(args.findings)
    names = list(PROJECTS.values()) if args.project == "both" else [PROJECTS[args.project]]
    result = run(names, findings, _read(FACTS_PATH), _read(LAYER_FACTS_PATH), scanner_version=scanner_version)
    print(format_report(result))
    if args.no_save:
        print("\nnot saved (--no-save)")
    else:
        print("\nsaved to", write_scores(result, args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
