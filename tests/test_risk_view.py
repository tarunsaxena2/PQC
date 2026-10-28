"""Tests for src/risk_view.py: the rows the dashboard page shows."""
import json
from pathlib import Path

import pytest

from src import risk_before_after as rba
from src import risk_pipeline as rp
from src import risk_sensitivity as sens
from src import risk_view as view

DATA = Path(__file__).parent / "data"
VIDEO = rp.PROJECTS["video"]


@pytest.fixture(scope="module")
def scores():
    findings = json.loads((DATA / "layers_sample_findings.json").read_text(encoding="utf-8"))["findings"]
    facts = json.loads((DATA / "risk_sample_facts.json").read_text(encoding="utf-8"))
    return rp.run(list(rp.PROJECTS.values()), findings, facts, json.loads(rp.LAYER_FACTS_PATH.read_text(encoding="utf-8")))


def test_project_rows(scores):
    rows = view.project_rows(scores)
    assert [r["project"] for r in rows] == list(rp.PROJECTS.values())
    assert rows[0]["band"] == "Critical" and rows[1]["band"] == "High" and rows[1]["not scored"] == "-"
    assert all(isinstance(r["overall %"], float) for r in rows)


def test_layer_rows_cover_every_layer_of_every_project_with_the_reason_when_not_scored(scores):
    rows = view.layer_rows(scores)
    assert len(rows) == 6
    image_frame = next(r for r in rows if r["project"] == rp.PROJECTS["image"] and r["layer"].startswith("L2"))
    assert image_frame["status"] == "not_present" and image_frame["overall %"] is None and "keyless" in image_frame["basis"]
    video_frame = next(r for r in rows if r["project"] == VIDEO and r["layer"].startswith("L2"))
    assert video_frame["status"] == "scored" and video_frame["basis"] == "declared inputs, provisional"


def test_factor_rows_show_not_applicable_factors(scores):
    layer = next(p for p in scores["projects"] if p["project"] == VIDEO)["layers"]["frame_key"]
    rows = {r["factor"]: r["value"] for r in view.factor_rows(layer)}
    assert rows["F2 qubit cost"] == "n/a" and rows["F3 classical key weakness"] == "n/a" and rows["F1 quantum exposure"] == 10.0
    assert len(rows) == 8


def test_z_rows_have_the_three_scenarios(scores):
    rows = view.z_rows(scores)
    assert len(rows) == 4 and all({"Z = 5", "Z = 10", "Z = 20"} <= set(r) for r in rows)
    assert all(r["Z = 5"] >= r["Z = 20"] for r in rows)


def test_before_after_rows(scores):
    rows = view.before_after_rows(rba.compute(scores))
    assert len(rows) == 2 + 4                                   # image: 1 layer + project; video: 3 layers + project
    video_total = next(r for r in rows if r["project"] == VIDEO and r["layer"] == "whole project")
    assert video_total["before band"] == "High" and video_total["after band"] == "Low" and video_total["drop"] > 50


def test_sensitivity_and_ranking_rows(scores):
    result = sens.run(scores, draws=50)
    rows = view.sensitivity_rows(result)
    assert len(rows) == 12 and {r["band stable"] for r in rows} <= {"yes", "no"}
    ranking = view.ranking_rows(result)
    assert len(ranking) == 3 and all(r["stable"] == "yes" for r in ranking) and "image before > video before" in [r["ranking"] for r in ranking]


def test_load_json_returns_none_for_a_missing_file(tmp_path):
    assert view.load_json(tmp_path / "nope.json") is None


def test_load_json_reads_a_file(tmp_path):
    (tmp_path / "x.json").write_text('{"a": 1}', encoding="utf-8")
    assert view.load_json(tmp_path / "x.json") == {"a": 1}
