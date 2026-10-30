"""pqc_advisor.py - what to replace each protection layer with (Phase 2, Week 1, Days 3-4).

For every layer of src/layers.py and each project (image, video) the advisor gives:
technique, parameter set, sizes in bytes, the reason, and the standard. The data is in
data/pqc_recommendations.json; this file only loads it, checks it, and answers questions.

Functions
---------
    load_recommendations(path=None)    -> dict, checked (raises ValueError with the problem)
    advise(project, layer)             -> dict for one layer
    advise_project(project)            -> {layer: dict} for all layers
    sizes_for(name)                    -> dict of sizes in bytes for one parameter set
    hybrid_overhead_bytes()            -> bytes the hybrid blob adds to the message

Command line (from the repo root):
    python -m src.pqc_advisor --project image
    python -m src.pqc_advisor --project both

The advisor recommends; it never changes a finding or a score. Scores come from src/risk_score.py.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.layers import LAYERS

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PATH = ROOT / "data" / "pqc_recommendations.json"
PROJECTS = ("image", "video")
STATUSES = ("present", "not_present", "pending")
REQUIRED_KEYS = ("status", "current", "technique", "parameter_set", "symmetric",
                 "sizes_keys", "standard", "reason", "priority")

_cache: dict = {}


def load_recommendations(path=None) -> dict:
    """Read and check the recommendations file. Raises ValueError that names the problem."""
    path = Path(path) if path else DEFAULT_PATH
    key = str(path)
    if key in _cache:
        return _cache[key]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as err:
        raise ValueError(f"recommendations file not found: {path}") from err
    except json.JSONDecodeError as err:
        raise ValueError(f"recommendations file is not valid JSON: {err}") from err
    _check(data)
    _cache[key] = data
    return data


def _check(data: dict) -> None:
    """Every project has every layer; every layer has every key; every size name exists."""
    for top in ("sizes_bytes", "projects", "hybrid_blob"):
        if top not in data:
            raise ValueError(f"missing top-level key: {top}")
    sizes = data["sizes_bytes"]
    for project in PROJECTS:
        if project not in data["projects"]:
            raise ValueError(f"missing project: {project}")
        layers = data["projects"][project].get("layers", {})
        for layer in LAYERS:
            if layer not in layers:
                raise ValueError(f"project {project}: missing layer {layer}")
            entry = layers[layer]
            for field in REQUIRED_KEYS:
                if field not in entry:
                    raise ValueError(f"project {project}, layer {layer}: missing field {field}")
            if entry["status"] not in STATUSES:
                raise ValueError(f"project {project}, layer {layer}: bad status {entry['status']!r}")
            names = list(entry["sizes_keys"])
            if entry["parameter_set"]:
                names.append(entry["parameter_set"])
            for name in names:
                if name not in sizes:
                    raise ValueError(f"project {project}, layer {layer}: unknown size entry {name!r}")
            if entry["status"] == "present" and not entry["reason"].strip():
                raise ValueError(f"project {project}, layer {layer}: reason is empty")
    blob_set = data["hybrid_blob"]["parameter_set"]
    if blob_set not in sizes:
        raise ValueError(f"hybrid_blob uses unknown parameter set {blob_set!r}")


def sizes_for(name: str, path=None) -> dict:
    """Sizes in bytes for one parameter set, for example sizes_for('ML-KEM-768')."""
    sizes = load_recommendations(path)["sizes_bytes"]
    if name not in sizes:
        raise KeyError(f"unknown parameter set: {name}")
    return dict(sizes[name])


def hybrid_overhead_bytes(path=None) -> int:
    """Bytes the hybrid blob adds to the message: KEM ciphertext + GCM nonce + GCM tag."""
    data = load_recommendations(path)
    kem = data["sizes_bytes"][data["hybrid_blob"]["parameter_set"]]["ciphertext"]
    gcm = data["sizes_bytes"]["AES-256-GCM"]
    return kem + gcm["nonce"] + gcm["tag"]


def advise(project: str, layer: str, path=None) -> dict:
    """The recommendation for one layer of one project (a copy; the data is not changed)."""
    if project not in PROJECTS:
        raise ValueError(f"project must be one of {PROJECTS}, not {project!r}")
    if layer not in LAYERS:
        raise ValueError(f"layer must be one of {LAYERS}, not {layer!r}")
    data = load_recommendations(path)
    entry = dict(data["projects"][project]["layers"][layer])
    entry["project"] = project
    entry["layer"] = layer
    entry["sizes"] = {name: dict(data["sizes_bytes"][name]) for name in entry["sizes_keys"]}
    if entry["parameter_set"]:
        entry["sizes"][entry["parameter_set"]] = dict(data["sizes_bytes"][entry["parameter_set"]])
    return entry


def advise_project(project: str, path=None) -> dict:
    """{layer: recommendation} for all layers of one project."""
    return {layer: advise(project, layer, path) for layer in LAYERS}


def _print(project: str) -> None:
    data = load_recommendations()
    print(f"\n=== {project} ({data['projects'][project]['project_name']}), "
          f"recommendations v{data['version']}")
    for layer, rec in advise_project(project).items():
        print(f"\n[{layer}] status: {rec['status']}")
        print(f"  now:       {rec['current']}")
        print(f"  replace:   {rec['technique']}")
        if rec["parameter_set"]:
            print(f"  parameter: {rec['parameter_set']}  sizes (bytes): {rec['sizes'][rec['parameter_set']]}")
        print(f"  reason:    {rec['reason']}")
    print(f"\nHybrid blob overhead: {hybrid_overhead_bytes()} bytes (KEM ciphertext + nonce + tag)")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Show the PQC recommendation for each layer")
    parser.add_argument("--project", choices=(*PROJECTS, "both"), default="both")
    args = parser.parse_args(argv)
    for project in (PROJECTS if args.project == "both" else (args.project,)):
        _print(project)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
