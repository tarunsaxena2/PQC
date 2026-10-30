"""Tests for src/risk_before_after.py: the migrated configuration is scored with the same engine."""
import json
from pathlib import Path

import pytest

from src import risk_before_after as rba
from src import risk_pipeline as rp
from src import risk_score as rs

DATA = Path(__file__).parent / "data"
IMAGE, VIDEO = rp.PROJECTS["image"], rp.PROJECTS["video"]


@pytest.fixture(scope="module")
def scores():
    findings = json.loads((DATA / "layers_sample_findings.json").read_text(encoding="utf-8"))["findings"]
    facts = json.loads((DATA / "risk_sample_facts.json").read_text(encoding="utf-8"))
    layer_facts = json.loads(rp.LAYER_FACTS_PATH.read_text(encoding="utf-8"))
    return rp.run(list(rp.PROJECTS.values()), findings, facts, layer_facts)


@pytest.fixture(scope="module")
def result(scores):
    return rba.compute(scores)


def _project(result, name):
    return next(p for p in result["projects"] if p["project"] == name)


def test_the_after_inputs_keep_the_exposure_kind_and_use_the_lowest_construction_level():
    for name in ("encryption", "frame_key", "integrity"):
        after = rba.after_inputs(name, {"f6_kind": "keyed_bypassable", "f1_kind": "shor", "modulus_bits": 8})
        assert after["f6_kind"] == "keyed_bypassable" and after["f4_level"] == "aead_or_oaep" and "modulus_bits" not in after


def test_encryption_becomes_ml_kem_and_the_symmetric_layers_become_256_bit_grover_cases():
    assert rba.after_inputs("encryption", {"f6_kind": "keyless"})["f1_kind"] == "nist_pqc"
    for name in ("frame_key", "integrity"):
        after = rba.after_inputs(name, {"f6_kind": "keyless"})
        assert after["f1_kind"] == "grover" and after["effective_bits"] == 128


def test_every_scored_layer_has_a_before_and_an_after(result):
    assert set(_project(result, IMAGE)["layers"]) == {"encryption"}
    assert set(_project(result, VIDEO)["layers"]) == {"encryption", "frame_key", "integrity"}


def test_the_score_drops_for_every_migrated_layer_and_every_project(result):
    for project in result["projects"]:
        assert project["drop"] > 0
        for layer in project["layers"].values():
            assert layer["after"]["overall"] < layer["before"]["overall"] and layer["drop"] > 0


def test_after_migration_every_layer_and_project_is_low(result):
    for project in result["projects"]:
        assert project["after"]["band"] == "Low"
        assert all(layer["after"]["band"] == "Low" for layer in project["layers"].values())


def test_a_floor_remains_because_f1_is_not_zero(result):
    for project in result["projects"]:
        for layer in project["layers"].values():
            assert layer["after"]["overall"] > 4.0


def test_the_numbers_equal_the_engine_for_the_same_configuration(result):
    layer = _project(result, VIDEO)["layers"]["encryption"]["after"]
    direct = rs.score_layer({"f1_kind": "nist_pqc", "f4_level": "aead_or_oaep", "f6_kind": "keyed_bypassable"}, result["assumptions"])
    assert layer["overall"] == pytest.approx(direct["overall"])
    assert layer["overall"] == pytest.approx(4.6, abs=0.05)


def test_known_values(result):
    video = _project(result, VIDEO)
    assert video["layers"]["frame_key"]["after"]["overall"] == pytest.approx(7.3, abs=0.05)
    assert video["layers"]["integrity"]["after"]["overall"] == pytest.approx(7.3, abs=0.05)
    assert video["before"]["overall"] == pytest.approx(64.1, abs=0.1) and video["after"]["overall"] == pytest.approx(7.0, abs=0.1)
    assert _project(result, IMAGE)["after"]["overall"] == pytest.approx(4.7, abs=0.05)


def test_the_result_names_its_version_and_limits_and_is_json(result):
    assert result["weights_version"] == "v1.0" and "provisional" in result["label"] and "floor" in result["label"]
    json.dumps(result)


def test_layers_that_were_not_scored_are_left_out(scores):
    partial = json.loads(json.dumps(scores))
    video = next(p for p in partial["projects"] if p["project"] == VIDEO)
    video["layers"]["frame_key"] = {"status": "pending", "reason": "x"}
    out = rba.compute(partial)
    assert set(_project(out, VIDEO)["layers"]) == {"encryption", "integrity"}


def test_the_report_text_shows_before_after_and_drop(result):
    text = rba.format_report(result)
    assert "->" in text and "drop" in text and IMAGE in text and VIDEO in text
