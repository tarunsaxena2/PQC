"""docs/risk_validation.md must agree with the code: every number in it is recomputed here, and every test it names must exist."""
import json
import re
from pathlib import Path

import pytest

from src import risk_score as rs

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "risk_validation.md"
PLAN = {"X": 5, "Y": 2, "Z": 10}
CASES = {
    "RSA-512 without padding": {"f1_kind": "shor", "modulus_bits": 512, "f4_level": "no_padding_deterministic", "f6_kind": "keyless"},
    "RSA-1024 without padding": {"f1_kind": "shor", "modulus_bits": 1024, "f4_level": "no_padding_deterministic", "f6_kind": "keyless"},
    "RSA-2048 with OAEP": {"f1_kind": "shor", "modulus_bits": 2048, "f4_level": "aead_or_oaep", "f6_kind": "keyless"},
    "ML-KEM-768 + AES-256-GCM": {"f1_kind": "nist_pqc", "f4_level": "aead_or_oaep", "f6_kind": "keyless"},
}
LABELS = {"image_before": "Image, before", "image_after": "Image, after", "video_before": "Video, before", "video_after": "Video, after"}


def _doc():
    return DOC.read_text(encoding="utf-8")


def _output(name):
    path = ROOT / "outputs" / name
    if not path.exists():
        pytest.skip(f"outputs/{name} does not exist yet")
    return json.loads(path.read_text(encoding="utf-8"))


def test_the_reference_values_in_the_doc_are_the_codes():
    for name, layer in CASES.items():
        s = rs.score_layer(layer, PLAN)
        assert f"| {name} | {s['quantum']:.1f} | {s['classical']:.1f} | {s['overall']:.1f} |" in _doc(), name


def test_the_reference_order_line_matches_the_code():
    scores = [rs.score_layer(layer, PLAN)["overall"] for layer in CASES.values()]
    assert scores == sorted(scores, reverse=True)
    assert " > ".join(f"{s:.1f}" for s in scores) in _doc()


def test_the_doc_names_the_weights_version_and_the_assumptions_of_the_weights_file():
    w = rs.load_weights()
    a = w["assumptions"]
    assert f"**{w['version']}**" in _doc() and f"X = {a['X']}, Y = {a['Y']}, Z = {a['Z']}" in _doc()


def test_every_test_the_doc_names_exists():
    named = set(re.findall(r"`(test_[a-z0-9_]+)`", _doc()))
    assert len(named) >= 10
    source = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "tests").glob("test_*.py"))
    missing = sorted(name for name in named if f"def {name}(" not in source)
    assert missing == [], f"the doc names tests that do not exist: {missing}"


def test_the_sensitivity_table_matches_the_committed_study():
    study = _output("risk_sensitivity.json")
    for case, label in LABELS.items():
        cells = " | ".join(f"{row['min']:.1f} to {row['max']:.1f}" for row in study["ranges"][case])
        assert f"| {label} | {cells} |" in _doc(), case


def test_the_ranking_counts_and_weight_sets_match_the_committed_study():
    study = _output("risk_sensitivity.json")
    assert all(r["stable"] for r in study["rankings"]) and f"{study['weight_sets']} weight sets" in _doc()
    for r in study["rankings"]:
        assert f"{r['held']} of {r['of']}" in _doc()


def test_the_statement_about_the_unstable_video_band_is_true():
    study = _output("risk_sensitivity.json")
    changes = {row["Z"]: row["band_changes"] for row in study["ranges"]["video_before"]}
    assert changes == {5: True, 10: True, 20: False}                     # the doc says: unstable at Z = 5 and 10
    assert not any(row["band_changes"] for case in ("image_before", "image_after", "video_after") for row in study["ranges"][case])


def test_the_project_scores_quoted_in_the_doc_match_the_committed_outputs():
    scores = _output("risk_scores.json")
    video = next(p for p in scores["projects"] if "Video" in p["project"])
    image = next(p for p in scores["projects"] if "part1" in p["project"])
    assert f"{image['layers']['encryption']['overall']:.1f} for the image project" in _doc()
    assert f"{video['layers']['encryption']['overall']:.1f} for the video encryption layer" in _doc()
    after = _output("risk_before_after.json")
    floors = [p["after"]["overall"] for p in after["projects"]]
    assert f"{min(floors):.1f} to {max(floors):.1f}" in _doc()


def test_the_doc_states_its_limits():
    text = _doc()
    for phrase in ("They do **not** show that it is calibrated", "no ground truth", "Aer simulator, toy size", "provisional", "not re-measured here"):
        assert phrase in text, phrase
