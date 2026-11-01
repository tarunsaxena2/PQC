"""CSV/PDF export and the Advisor and Before/After pages (Week 3, Day 4).

The export only formats the result of src/risk_before_after.py. The fixture below builds that result with the real
engine from synthetic 'before' inputs, so no generated file is needed.
"""
import json
from pathlib import Path

import pytest

from src import before_after_export as ex
from src import pqc_advisor as adv
from src import risk_before_after as rba
from src import risk_score as rs

ROOT = Path(__file__).resolve().parents[1]
ASSUME = {"X": 5, "Y": 2, "Z": 10, "Z_scenarios": [5, 10, 20], "status": "provisional"}

LAYERS = {
    "image": {"encryption": {"f1_kind": "shor", "modulus_bits": 256, "f4_level": "no_padding_deterministic", "f6_kind": "keyless"}},
    "video": {"encryption": {"f1_kind": "shor", "modulus_bits": 2048, "f4_level": "no_padding_deterministic", "f6_kind": "keyed_bypassable"},
              "frame_key": {"f1_kind": "grover", "effective_bits": 128, "f4_level": "weak_hash_of_passphrase", "f6_kind": "keyed_bypassable"},
              "integrity": {"f1_kind": "grover", "effective_bits": 128, "f4_level": "weak_hash_of_passphrase", "f6_kind": "keyed_bypassable"}},
}


def _scores():
    w = rs.load_weights()
    projects = []
    for name, layers in (("Final-Year-project-part1", LAYERS["image"]), ("Secure-Video-Steganography", LAYERS["video"])):
        out = {}
        for lname, inputs in layers.items():
            f4 = inputs["f4_level"] if inputs["f4_level"] in w["f4"] else "no_padding_deterministic"
            inputs = {**inputs, "f4_level": f4}
            s = rs.score_layer(inputs, ASSUME, w)
            out[lname] = {"status": "scored", "inputs": inputs, **{k: s[k] for k in ("quantum", "classical", "overall", "band")}}
        for lname in ("encryption", "frame_key", "integrity"):
            out.setdefault(lname, {"status": "not_present"})
        projects.append({"project": name, "layers": out, "partial": False})
    return {"assumptions": ASSUME, "projects": projects}


@pytest.fixture(scope="module")
def ba():
    return rba.compute(_scores())


def test_rows_cover_every_layer_and_the_project(ba):
    rows = ex.before_after_rows(ba)
    assert len(rows) == (1 + 1) + (3 + 1)
    assert {r["layer"] for r in rows} == {"encryption", "frame_key", "integrity", "PROJECT"}
    assert all(r["weights_version"] == ba["weights_version"] for r in rows)
    assert all(r["after_overall"] < r["before_overall"] for r in rows)


def test_csv_header_encoding_and_values(ba):
    raw = ex.before_after_csv(ba)
    assert raw.startswith(b"\xef\xbb\xbf") and b"\r\n" in raw
    lines = raw.decode("utf-8-sig").splitlines()
    assert lines[0].split(",") == list(ex.BEFORE_AFTER_COLUMNS)
    assert len(lines) == 1 + 6


def test_export_matches_the_engine_numbers(ba):
    rows = {(r["project"], r["layer"]): r for r in ex.before_after_rows(ba)}
    for p in ba["projects"]:
        row = rows[(p["project"], "PROJECT")]
        assert row["before_overall"] == round(p["before"]["overall"], 1)
        assert row["after_overall"] == round(p["after"]["overall"], 1)
        assert row["drop"] == round(p["drop"], 1)


def test_csv_never_writes_a_formula():
    assert ex.csv_safe("=1+1").startswith("'") and ex.csv_safe("@SUM(A1)").startswith("'")
    assert ex.csv_safe("-5") == "-5" and ex.csv_safe(7.5) == "7.5" and ex.csv_safe(None) == ""
    raw = ex._csv_bytes([{"a": "=cmd|' /C calc'!A0"}], ("a",)).decode("utf-8-sig")
    assert raw.splitlines()[1].startswith("'")


def test_pdfs_are_built(ba):
    assert ex.before_after_pdf(ba, generated="2026-11-01").startswith(b"%PDF-")
    advice = {k: adv.advise_project(k) for k in adv.PROJECTS}
    assert ex.advisor_pdf(advice, generated="2026-11-01").startswith(b"%PDF-")
    assert ex._doc("a <b> & c \u0939\u093f", [("h <i>", ["x & y"], [["c"], ["<z>"]])]).startswith(b"%PDF-")


def test_advisor_csv_has_every_project_and_layer():
    advice = {k: adv.advise_project(k) for k in adv.PROJECTS}
    rows = ex.advisor_rows(advice)
    assert len(rows) == 6 and {(r["project"], r["layer"]) for r in rows} == {(p, l) for p in ("image", "video") for l in adv.LAYERS}
    assert any("ML-KEM-768" in r["sizes_bytes"] and "ciphertext=1088" in r["sizes_bytes"] for r in rows)
    assert ex.advisor_csv(advice).startswith(b"\xef\xbb\xbf")


# ---- pages ----
def _page(name):
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest
    from tests import APPTEST_TIMEOUT
    return AppTest.from_file(str(ROOT / "src" / "pqcweb" / name), default_timeout=APPTEST_TIMEOUT)


def test_advisor_page_runs_and_lists_both_projects():
    at = _page("page_advisor.py").run()
    assert not at.exception, at.exception
    at.radio(key="advisor_project").set_value("video").run()
    assert not at.exception
    assert any("Video project" in s.value for s in at.subheader)


def test_before_after_page_runs_with_a_result_file(monkeypatch, tmp_path, ba):
    from src import risk_view
    path = tmp_path / "risk_before_after.json"
    path.write_text(json.dumps(ba), encoding="utf-8")
    monkeypatch.setattr(risk_view, "BEFORE_AFTER_PATH", path)
    at = _page("page_before_after.py").run()
    assert not at.exception, at.exception
    assert len(at.subheader) == 2 and len(at.metric) == 6


def test_before_after_page_without_a_result_file_says_what_to_run(monkeypatch, tmp_path):
    from src import risk_view
    monkeypatch.setattr(risk_view, "BEFORE_AFTER_PATH", tmp_path / "missing.json")
    at = _page("page_before_after.py").run()
    assert not at.exception, at.exception
    assert any("risk_before_after" in i.value for i in at.info)
