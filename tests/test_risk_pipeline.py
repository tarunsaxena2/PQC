"""Tests for src/risk_pipeline.py, using the real findings of both pinned projects (fixtures)."""
import copy
import json
from pathlib import Path

import pytest

from src import risk_pipeline as rp
from src import risk_score as rs

DATA = Path(__file__).parent / "data"
IMAGE, VIDEO = rp.PROJECTS["image"], rp.PROJECTS["video"]
PLAN = {"X": 5, "Y": 2, "Z": 10, "Z_scenarios": [5, 10, 20], "status": "test"}


def _findings():
    return json.loads((DATA / "layers_sample_findings.json").read_text(encoding="utf-8"))["findings"]


def _facts():
    return json.loads((DATA / "risk_sample_facts.json").read_text(encoding="utf-8"))


def _layer_facts():
    return json.loads((rp.LAYER_FACTS_PATH).read_text(encoding="utf-8"))


def _run(projects=(IMAGE, VIDEO), findings=None, facts=None):
    return rp.run(list(projects), findings if findings is not None else _findings(),
                  facts if facts is not None else _facts(), _layer_facts(), PLAN, rs.load_weights())


def _project(result, name):
    return next(p for p in result["projects"] if p["project"] == name)


def _rsa(bits, project=IMAGE, default=False, flags=("NO_PADDING",)):
    return {"project": project, "file": "x.py", "line": 1, "primitive": "RSA", "usage_purpose": "encrypt",
            "modulus_bits": bits, "is_default": default, "flags": list(flags)}


# ----------------------------------------------------------------------------- the real projects
def test_image_encryption_is_scored_at_the_worst_confirmed_size():
    layer = _project(_run(), IMAGE)["layers"]["encryption"]
    assert layer["status"] == "scored"
    assert [c["modulus_bits"] for c in layer["sizes_considered"]] == [8, 256]
    assert layer["modulus_bits_used"] == 8 and layer["band"] == "Critical"
    assert layer["overall"] == max(c["overall"] for c in layer["sizes_considered"])


def test_image_inputs_come_from_the_facts_and_flags():
    inputs = _project(_run(), IMAGE)["layers"]["encryption"]["inputs"]
    assert inputs["f1_kind"] == "shor" and inputs["f4_level"] == "no_padding_deterministic"
    assert inputs["f6_kind"] == "keyless"


def test_video_encryption_uses_the_confirmed_2048_ui_default():
    layer = _project(_run(), VIDEO)["layers"]["encryption"]
    assert layer["modulus_bits_used"] == 2048 and layer["inputs"]["f6_kind"] == "keyed_bypassable"
    assert layer["band"] == "High"


def test_layer_result_equals_the_engine_for_the_same_configuration():
    layer = _project(_run(), VIDEO)["layers"]["encryption"]
    direct = rs.score_layer({"f1_kind": "shor", "modulus_bits": 2048, "f4_level": "no_padding_deterministic",
                             "f6_kind": "keyed_bypassable"}, PLAN)
    assert layer["overall"] == pytest.approx(direct["overall"]) and layer["quantum"] == pytest.approx(direct["quantum"])
    assert layer["classical"] == pytest.approx(direct["classical"])


def test_video_size_scenarios_never_rise_with_the_size():
    scenarios = _project(_run(), VIDEO)["layers"]["encryption"]["size_scenarios"]
    assert [s["modulus_bits"] for s in scenarios] == [1024, 2048, 3072]
    overall = [s["overall"] for s in scenarios]
    assert overall == sorted(overall, reverse=True) and overall[0] > overall[1]


def test_z_scenarios_are_5_10_20_and_a_smaller_z_never_lowers_the_score():
    rows = _project(_run(), VIDEO)["layers"]["encryption"]["z_scenarios"]
    assert [r["Z"] for r in rows] == [5, 10, 20]
    assert [r["overall"] for r in rows] == sorted((r["overall"] for r in rows), reverse=True)


def test_layers_without_inputs_are_listed_not_guessed():
    image, video = _project(_run(), IMAGE), _project(_run(), VIDEO)
    assert image["layers"]["frame_key"]["status"] == "not_present" and image["partial"] is False
    assert video["layers_scored"] == ["encryption", "frame_key", "integrity"] and video["partial"] is False
    assert video["layers_not_scored"] == {}


def test_a_layer_still_pending_in_the_facts_is_not_scored_and_makes_the_project_partial():
    facts = _layer_facts()
    facts["projects"][VIDEO]["frame_key"] = {"status": "pending", "reason": "to be decided"}
    result = rp.run([VIDEO], _findings(), _facts(), facts, PLAN, rs.load_weights())
    video = _project(result, VIDEO)
    assert video["partial"] is True and video["layers_not_scored"] == {"frame_key": "pending"} and "frame_key" not in video["layers_scored"]


def test_project_score_follows_the_weakest_link_rule():
    for project in _run()["projects"]:
        overall = [project["layers"][name]["overall"] for name in project["layers_scored"]]
        assert project["project_score"]["overall"] == pytest.approx(0.7 * max(overall) + 0.3 * sum(overall) / len(overall))
    image = _project(_run(), IMAGE)
    assert image["project_score"]["overall"] == pytest.approx(image["layers"]["encryption"]["overall"])


def test_no_finding_is_unassigned_and_counts_match():
    result = _run()
    assert all(p["unassigned_findings"] == 0 for p in result["projects"])
    assert _project(result, IMAGE)["layers"]["encryption"]["findings_in_layer"] == 21
    assert _project(result, VIDEO)["layers"]["encryption"]["findings_in_layer"] == 9


def test_result_names_its_versions_and_is_json():
    result = _run()
    assert result["weights_version"] == "v1.0" and result["assumptions"]["Z"] == 10
    assert "not a probability" in result["label"] and "commit" in result["code"]
    assert "part1-rchannel-8bit" in result["size_overrides_applied"]
    json.dumps(result)


def test_one_project_can_be_scored_alone():
    assert [p["project"] for p in _run([VIDEO])["projects"]] == [VIDEO]


def test_inputs_are_not_modified():
    findings, facts = _findings(), _facts()
    before = (copy.deepcopy(findings), copy.deepcopy(facts))
    _run(findings=findings, facts=facts)
    assert (findings, facts) == before


# ----------------------------------------------------------------------------- not scored, never guessed
def test_unconfirmed_sizes_mean_no_score():
    facts = _facts()
    facts["size_overrides"] = [{**o, "confirmed": False} for o in facts["size_overrides"]]
    findings = [dict(f, modulus_bits=None) for f in _findings()]
    layer = _project(_run([IMAGE], findings, facts), IMAGE)["layers"]["encryption"]
    assert layer["status"] == "not_scored" and "modulus size" in layer["reason"]
    assert _project(_run([IMAGE], findings, facts), IMAGE)["project_score"] is None


def test_default_only_sizes_are_ignored():
    findings = [_rsa(512, default=True), _rsa(256)]
    layer = _project(_run([IMAGE], findings, {"size_overrides": [], "projects": {}}), IMAGE)["layers"]["encryption"]
    assert [c["modulus_bits"] for c in layer["sizes_considered"]] == [256]


def test_unknown_padding_means_no_score():
    findings = [_rsa(256, flags=())]
    layer = _project(_run([IMAGE], findings, {"size_overrides": [], "projects": {}}), IMAGE)["layers"]["encryption"]
    assert layer["status"] == "not_scored" and "padding" in layer["reason"]


def test_a_project_fact_can_supply_the_padding():
    findings = [_rsa(256, flags=())]
    facts = {"size_overrides": [], "projects": {IMAGE: {"padding": {"status": "none (textbook RSA)"}}}}
    assert _project(_run([IMAGE], findings, facts), IMAGE)["layers"]["encryption"]["status"] == "scored"


def test_a_bigger_confirmed_size_never_raises_the_layer_score():
    facts = {"size_overrides": [], "projects": {}}
    overall = [_project(_run([IMAGE], [_rsa(bits)], facts), IMAGE)["layers"]["encryption"]["overall"]
               for bits in (8, 128, 256, 512, 1024, 2048, 3072)]
    assert overall == sorted(overall, reverse=True)


# ----------------------------------------------------------------------------- output
def test_write_scores_round_trips_and_leaves_no_temp_file(tmp_path):
    path = rp.write_scores(_run(), tmp_path / "out" / "risk_scores.json")
    assert json.loads(path.read_text(encoding="utf-8"))["projects"][0]["project"] == IMAGE
    assert [p.name for p in path.parent.iterdir()] == ["risk_scores.json"]


def test_report_text_states_the_limits():
    text = rp.format_report(_run())
    assert "not a probability" in text and "Critical" in text and "High" in text and "Moderate" in text
    assert "provisional" in text and "declared (no scanner finding)" in text and "PARTIAL" not in text


def test_command_line_prints_without_saving(tmp_path, capsys):
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps({"scanner_version": "t", "findings": _findings()}), encoding="utf-8")
    assert rp.main(["--project", "video", "--findings", str(findings), "--no-save"]) == 0
    out = capsys.readouterr().out
    assert VIDEO in out and IMAGE not in out and "not saved" in out


# ----------------------------------------------------------------------------- the video frame key and CRC32 (weights v1.0)
def test_video_frame_key_is_scored_from_its_declared_inputs():
    layer = _project(_run(), VIDEO)["layers"]["frame_key"]
    assert layer["status"] == "scored" and layer["provisional_inputs"] is True and layer["declared_not_scanned"] is False
    assert layer["inputs"]["f1_kind"] == "grover" and layer["inputs"]["effective_bits"] == 128
    assert layer["factors"]["F1"] == 10 and layer["factors"]["F2"] is None and layer["factors"]["F3"] is None
    assert layer["overall"] == pytest.approx(35.8, abs=0.05) and layer["band"] == "Moderate"
    assert layer["findings_in_layer"] == 1                                     # the SHA-256 in frame_selector.py


def test_video_crc32_is_a_declared_layer_with_no_quantum_score():
    layer = _project(_run(), VIDEO)["layers"]["integrity"]
    assert layer["status"] == "scored" and layer["declared_not_scanned"] is True and layer["findings_in_layer"] == 0
    assert layer["quantum"] == 0 and layer["overall"] == pytest.approx(30.4, abs=0.05) and layer["band"] == "Moderate"
    assert layer["inputs"]["f1_kind"] == "non_crypto"


def test_the_declared_layers_give_their_rationale_and_source():
    for name in ("frame_key", "integrity"):
        layer = _project(_run(), VIDEO)["layers"][name]
        assert layer["rationale"] and "Tarun" in layer["source"] and "sir" in layer["source"]


def test_the_video_project_score_now_covers_three_layers():
    video = _project(_run(), VIDEO)
    assert video["project_score"]["overall"] == pytest.approx(64.1, abs=0.1) and video["project_score"]["band"] == "High"
    assert video["project_score"]["overall"] < video["layers"]["encryption"]["overall"]


def test_declared_layers_follow_the_z_scenarios_too():
    for name in ("frame_key", "integrity"):
        rows = _project(_run(), VIDEO)["layers"][name]["z_scenarios"]
        assert [r["Z"] for r in rows] == [5, 10, 20] and rows[0]["overall"] >= rows[2]["overall"]
