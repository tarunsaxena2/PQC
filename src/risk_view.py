"""risk_view.py - turns the risk outputs into plain rows for the dashboard page (no Streamlit here, so it can be tested).

Reads outputs/risk_scores.json, outputs/risk_sensitivity.json and outputs/risk_before_after.json; each may be missing.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCORES_PATH = ROOT / "outputs" / "risk_scores.json"
SENSITIVITY_PATH = ROOT / "outputs" / "risk_sensitivity.json"
BEFORE_AFTER_PATH = ROOT / "outputs" / "risk_before_after.json"
LAYER_ORDER = ("encryption", "frame_key", "integrity")
LAYER_TITLES = {"encryption": "L1 encryption", "frame_key": "L2 frame-selection key", "integrity": "L3 integrity"}
FACTOR_TITLES = {"F1": "F1 quantum exposure", "F2": "F2 qubit cost", "F3": "F3 classical key weakness", "F4": "F4 construction weakness",
                 "F5": "F5 data lifetime (Mosca)", "F5_eff": "F5 gated by F1", "F6": "F6 exposure", "F6_eff": "F6 gated by the layer's weakness"}


def load_json(path):
    """The JSON file as a dict, or None if it does not exist."""
    path = Path(path)
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def _pct(value):
    return None if value is None else round(float(value), 1)


def project_rows(scores: dict) -> list:
    """One row per project: scores, band and whether some layers are not scored."""
    rows = []
    for project in scores["projects"]:
        ps = project.get("project_score")
        rows.append({"project": project["project"], "quantum %": _pct(ps and ps["quantum"]), "classical %": _pct(ps and ps["classical"]),
                     "overall %": _pct(ps and ps["overall"]), "band": ps["band"] if ps else "not scored",
                     "layers scored": ", ".join(project["layers_scored"]) or "none",
                     "not scored": "; ".join(f"{k}: {v}" for k, v in project["layers_not_scored"].items()) or "-"})
    return rows


def layer_rows(scores: dict) -> list:
    """One row per project and layer, including layers that are not scored (with the reason)."""
    rows = []
    for project in scores["projects"]:
        for name in LAYER_ORDER:
            layer = project["layers"][name]
            row = {"project": project["project"], "layer": LAYER_TITLES[name], "status": layer["status"]}
            if layer["status"] == "scored":
                detail = (f"modulus {layer['modulus_bits_used']} bits" if "modulus_bits_used" in layer else
                          "declared inputs, provisional" if layer.get("provisional_inputs") else "from findings")
                row.update({"quantum %": _pct(layer["quantum"]), "classical %": _pct(layer["classical"]),
                            "overall %": _pct(layer["overall"]), "band": layer["band"], "basis": detail})
            else:
                row.update({"quantum %": None, "classical %": None, "overall %": None, "band": "-", "basis": layer.get("reason") or "-"})
            rows.append(row)
    return rows


def factor_rows(layer: dict) -> list:
    """The factor breakdown of one scored layer (a factor that does not apply is shown as 'n/a')."""
    return [{"factor": FACTOR_TITLES[key], "value": "n/a" if value is None else round(float(value), 1)}
            for key, value in layer["factors"].items()]


def z_rows(scores: dict) -> list:
    """Overall % at each Z scenario, per project and scored layer."""
    rows = []
    for project in scores["projects"]:
        for name in LAYER_ORDER:
            layer = project["layers"][name]
            if layer.get("status") == "scored":
                row = {"project": project["project"], "layer": LAYER_TITLES[name]}
                row.update({f"Z = {z['Z']}": _pct(z["overall"]) for z in layer["z_scenarios"]})
                rows.append(row)
    return rows


def before_after_rows(ba: dict) -> list:
    """Before and after, per layer and per project."""
    rows = []
    for project in ba["projects"]:
        for name, layer in project["layers"].items():
            rows.append({"project": project["project"], "layer": LAYER_TITLES[name], "before %": _pct(layer["before"]["overall"]),
                         "before band": layer["before"]["band"], "after %": _pct(layer["after"]["overall"]),
                         "after band": layer["after"]["band"], "drop": _pct(layer["drop"]), "replacement": layer["replacement"]})
        rows.append({"project": project["project"], "layer": "whole project", "before %": _pct(project["before"]["overall"]),
                     "before band": project["before"]["band"], "after %": _pct(project["after"]["overall"]),
                     "after band": project["after"]["band"], "drop": _pct(project["drop"]), "replacement": "-"})
    return rows


def sensitivity_rows(sens: dict) -> list:
    """Lowest and highest overall % over all weight sets, per case and Z."""
    rows = []
    for case, entries in sens["ranges"].items():
        for e in entries:
            rows.append({"case": case.replace("_", " "), "Z": e["Z"], "base %": _pct(e["base"]), "lowest %": _pct(e["min"]),
                         "highest %": _pct(e["max"]), "bands seen": "/".join(e["bands_seen"]),
                         "band stable": "no" if e["band_changes"] else "yes"})
    return rows


def ranking_rows(sens: dict) -> list:
    return [{"ranking": r["ranking"].replace("_", " "), "holds in": f"{r['held']} of {r['of']}", "stable": "yes" if r["stable"] else "NO"}
            for r in sens["rankings"]]
