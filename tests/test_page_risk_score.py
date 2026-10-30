"""The Risk Score page renders from real outputs (Streamlit AppTest)."""
import json
from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

import sys  # noqa: E402

from src import risk_before_after as rba  # noqa: E402
from src import risk_pipeline as rp  # noqa: E402
from src import risk_sensitivity as sens  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
# The page imports risk_view by its top-level name (the src folder is on its path), which is a different module object from
# src.risk_view. The tests must patch the one the page uses.
sys.path.insert(0, str(ROOT / "src"))
import risk_view  # noqa: E402
PAGE = ROOT / "src" / "pqcweb" / "page_risk_score.py"
DATA = Path(__file__).parent / "data"


def _outputs(tmp_path):
    findings = json.loads((DATA / "layers_sample_findings.json").read_text(encoding="utf-8"))["findings"]
    facts = json.loads((DATA / "risk_sample_facts.json").read_text(encoding="utf-8"))
    scores = rp.run(list(rp.PROJECTS.values()), findings, facts, json.loads(rp.LAYER_FACTS_PATH.read_text(encoding="utf-8")))
    paths = {"scores": tmp_path / "risk_scores.json", "sens": tmp_path / "risk_sensitivity.json", "ba": tmp_path / "risk_before_after.json"}
    paths["scores"].write_text(json.dumps(scores), encoding="utf-8")
    paths["sens"].write_text(json.dumps(sens.run(scores, 30)), encoding="utf-8")
    paths["ba"].write_text(json.dumps(rba.compute(scores)), encoding="utf-8")
    return paths


def _run(monkeypatch, paths):
    monkeypatch.setattr(risk_view, "SCORES_PATH", paths["scores"])
    monkeypatch.setattr(risk_view, "SENSITIVITY_PATH", paths["sens"])
    monkeypatch.setattr(risk_view, "BEFORE_AFTER_PATH", paths["ba"])
    return AppTest.from_file(str(PAGE), default_timeout=120).run()


def test_the_page_renders_every_section_from_real_outputs(tmp_path, monkeypatch):
    at = _run(monkeypatch, _outputs(tmp_path))
    assert not at.exception
    headings = [s.value for s in at.subheader]
    for title in ("Projects", "Layers", "Factor breakdown", "Before and after migration", "Sensitivity to the weights", "Limits"):
        assert title in headings
    assert len(at.dataframe) >= 6 and len(at.metric) == 2


def test_the_page_says_the_assumptions_are_provisional_and_the_score_is_not_a_probability(tmp_path, monkeypatch):
    at = _run(monkeypatch, _outputs(tmp_path))
    assert any("provisional" in w.value for w in at.warning)
    assert any("not a probability" in c.value for c in at.caption) or any("not a probability" in m.value for m in at.markdown)


def test_the_page_shows_the_two_projects_with_their_bands(tmp_path, monkeypatch):
    at = _run(monkeypatch, _outputs(tmp_path))
    values = {m.label: m.value for m in at.metric}
    assert "Critical" in values[rp.PROJECTS["image"]] and "High" in values[rp.PROJECTS["video"]]


def test_the_page_tells_what_to_run_when_there_are_no_scores(tmp_path, monkeypatch):
    monkeypatch.setattr(risk_view, "SCORES_PATH", tmp_path / "missing.json")
    at = AppTest.from_file(str(PAGE), default_timeout=60).run()
    assert not at.exception and any("python -m src.risk_pipeline" in i.value for i in at.info)


def test_the_page_tells_what_to_run_when_the_other_outputs_are_missing(tmp_path, monkeypatch):
    paths = _outputs(tmp_path)
    paths["sens"].unlink()
    paths["ba"].unlink()
    at = _run(monkeypatch, paths)
    assert not at.exception
    texts = " ".join(i.value for i in at.info)
    assert "risk_sensitivity" in texts and "risk_before_after" in texts
