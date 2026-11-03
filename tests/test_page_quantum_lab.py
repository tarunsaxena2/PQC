"""The Quantum Lab page renders from synthetic evidence (Streamlit AppTest)."""
from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

from src import evidence_gate  # noqa: E402
from src import quantum_lab_view as view  # noqa: E402
from tests.test_evidence_gate import _world, _write  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "src" / "pqcweb" / "page_quantum_lab.py"


def _patch(monkeypatch, tmp_path, with_runs=True):
    runs, metrics = _world(tmp_path) if with_runs else ([], [])
    runs_path, metrics_path = _write(tmp_path, runs, metrics)
    builders = [str((ROOT / b).resolve()) for b in evidence_gate.BUILDERS]
    rows = view.verification_rows(runs_path, metrics_path, tmp_path, builders)
    monkeypatch.setattr(view, "load_all", lambda: (runs, metrics))
    monkeypatch.setattr(view, "verification_rows", lambda: rows)
    monkeypatch.setattr(view, "description_text", lambda record, root=None: "description of the circuit")
    return runs


def test_the_page_renders_every_section(tmp_path, monkeypatch):
    _patch(monkeypatch, tmp_path)
    at = AppTest.from_file(str(PAGE), default_timeout=120).run()
    assert not at.exception
    headings = [s.value for s in at.subheader]
    for title in ("Verification", "Evidence table", "Counts and circuit of one run", "Grover: success against iterations",
                  "Circuit metrics (Q4)", "Limits"):
        assert title in headings
    assert len(at.dataframe) >= 3 and len(at.selectbox) == 1


def test_the_page_says_every_result_is_simulator_toy_size(tmp_path, monkeypatch):
    _patch(monkeypatch, tmp_path)
    at = AppTest.from_file(str(PAGE), default_timeout=120).run()
    assert any("Aer simulator, toy size" in w.value for w in at.warning)


def test_the_page_tells_what_to_run_when_there_are_no_runs(tmp_path, monkeypatch):
    _patch(monkeypatch, tmp_path, with_runs=False)
    at = AppTest.from_file(str(PAGE), default_timeout=60).run()
    assert not at.exception and any("No quantum runs recorded yet" in i.value for i in at.info)
