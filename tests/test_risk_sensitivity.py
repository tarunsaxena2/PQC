"""Tests for src/risk_sensitivity.py, on the real findings of both pinned projects (fixtures)."""
import json
from pathlib import Path

import pytest

from src import risk_pipeline as rp
from src import risk_score as rs
from src import risk_sensitivity as sens

DATA = Path(__file__).parent / "data"


@pytest.fixture(scope="module")
def scores():
    findings = json.loads((DATA / "layers_sample_findings.json").read_text(encoding="utf-8"))["findings"]
    facts = json.loads((DATA / "risk_sample_facts.json").read_text(encoding="utf-8"))
    layer_facts = json.loads(rp.LAYER_FACTS_PATH.read_text(encoding="utf-8"))
    return rp.run(list(rp.PROJECTS.values()), findings, facts, layer_facts)


@pytest.fixture(scope="module")
def result(scores):
    return sens.run(scores, draws=300)


def test_the_four_cases_come_from_the_scores(scores):
    cases = sens.configs_from_scores(scores)
    assert set(cases) == {"image_before", "image_after", "video_before", "video_after"}
    assert cases["image_before"]["modulus_bits"] == 8 and cases["video_before"]["modulus_bits"] == 2048
    assert cases["image_after"] == {"f1_kind": "nist_pqc", "f4_level": "aead_or_oaep", "f6_kind": "keyless"}
    assert cases["video_after"]["f6_kind"] == "keyed_bypassable"


def test_one_at_a_time_changes_each_weight_by_20_percent_both_ways():
    w = rs.load_weights()
    variants = list(sens.one_at_a_time(w))
    assert len(variants) == 2 * (3 + 3 + 2)
    labels = [label for label, _ in variants]
    assert "quantum.F1 +20%" in labels and "overall.classical -20%" in labels
    for label, changed in variants:
        rs.validate_weights(changed)
        assert w != changed


def test_one_at_a_time_keeps_each_group_adding_up_to_one():
    for _, changed in sens.one_at_a_time(rs.load_weights()):
        for group in sens.GROUPS:
            assert sum(changed[group].values()) == pytest.approx(1.0)


def test_random_weights_are_valid_and_repeatable():
    w = rs.load_weights()
    first = list(sens.random_weights(w, 50))
    again = list(sens.random_weights(w, 50))
    assert first == again and len(first) == 50
    for changed in first:
        rs.validate_weights(changed)


def test_random_weights_differ_from_each_other_and_from_the_base():
    w = rs.load_weights()
    draws = list(sens.random_weights(w, 5))
    assert len({json.dumps(d["quantum"]) for d in draws}) == 5 and all(d["quantum"] != w["quantum"] for d in draws)


def test_the_base_score_is_inside_its_range(result):
    for rows in result["ranges"].values():
        for row in rows:
            assert row["min"] <= row["base"] <= row["max"]


def test_base_scores_equal_the_engine(result, scores):
    layer = scores["projects"][0]["layers"]["encryption"]
    row = next(r for r in result["ranges"]["image_before"] if r["Z"] == 10)
    assert row["base"] == pytest.approx(layer["overall"])


def test_the_three_rankings_are_stable(result):
    assert len(result["rankings"]) == 3
    assert all(r["stable"] and r["held"] == r["of"] for r in result["rankings"])


def test_weight_set_count_and_z_scenarios(result):
    assert result["weight_sets"] == 1 + 16 + 300 and result["Z_scenarios"] == [5, 10, 20]
    assert all(r["of"] == 3 * result["weight_sets"] for r in result["rankings"])


def test_after_migration_scores_stay_low_for_every_weight_set(result):
    for case in ("image_after", "video_after"):
        assert all(row["max"] < 25 and row["bands_seen"] == ["Low"] for row in result["ranges"][case])


def test_the_result_is_repeatable_and_json(scores):
    assert sens.run(scores, 100)["ranges"] == sens.run(scores, 100)["ranges"]
    json.dumps(sens.run(scores, 20))


def test_a_ranking_that_does_not_hold_is_reported_as_not_stable():
    weak = {"f1_kind": "nist_pqc", "f4_level": "aead_or_oaep", "f6_kind": "keyless"}
    strong = {"f1_kind": "shor", "modulus_bits": 8, "f4_level": "no_padding_deterministic", "f6_kind": "keyless"}
    out = sens.analyse({"image_before": weak, "video_before": strong}, draws=10)
    assert out["rankings"][0]["ranking"] == "image_before > video_before" and out["rankings"][0]["stable"] is False
    assert out["rankings"][0]["held"] == 0


def test_report_text_names_the_limits_and_the_ranking_result(result):
    text = sens.format_report(result)
    assert "STABLE" in text and "Only the weights change" in text and "image_before > video_before" in text
