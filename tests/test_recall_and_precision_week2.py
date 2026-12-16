"""Week 2, Days 3-4: the recall ground truth and the second precision sample stay consistent with their docs and tools."""
import csv
import os
import re

import pytest

yaml = pytest.importorskip("yaml")

import evaluate as ev  # noqa: E402
from tools import week2_precision, week2_recall  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = week2_recall.SAMPLES


# ---------- recall ----------

def test_every_expected_line_in_the_yaml_has_an_EXPECT_marker_and_the_other_way_round():
    truth = week2_recall.load_truth()
    for sample in truth["samples"]:
        with open(os.path.join(SAMPLES, sample["file"]), encoding="utf-8") as fh:
            marked = {i for i, line in enumerate(fh, 1) if "# EXPECT:" in line}
        assert {e["line"] for e in sample["expected"]} == marked, sample["file"]


def test_the_ground_truth_says_an_ai_wrote_it():
    assert "Claude (AI)" in week2_recall.load_truth()["note"]


def test_the_clean_file_gives_no_finding():
    assert [f for f in week2_recall.scan_samples() if f["file"] in week2_recall.NEGATIVES] == []


def test_measure_counts_found_missed_and_strict_matches():
    truth = {"samples": [{"file": "a.py", "expected": [{"line": 10, "what": "RSA keygen"}, {"line": 20, "what": "SHA1"},
                                                       {"line": 30, "what": "ECC keygen"}]}]}
    findings = [{"file": "a.py", "line": 11, "primitive": "RSA"},          # within 2 lines: found
                {"file": "a.py", "line": 20, "primitive": "AES"},          # right place, wrong family: found, not strict
                {"file": "b.py", "line": 30, "primitive": "ECC"}]          # wrong file: missed
    res = week2_recall.measure(truth, findings)
    assert (res["expected"], res["found"], res["found_strict"]) == (3, 2, 1)
    assert res["missed"] == [{"file": "a.py", "line": 30, "what": "ECC keygen"}]
    assert res["by_family"]["RSA"] == [1, 1] and res["by_family"]["ECC"] == [0, 1]


def test_the_recall_doc_is_up_to_date_with_the_tool():
    findings = week2_recall.scan_samples()
    res = week2_recall.measure(week2_recall.load_truth(), findings)
    extra = {"negatives": sum(1 for f in findings if f["file"] in week2_recall.NEGATIVES)}
    with open(week2_recall.DOC, encoding="utf-8") as fh:
        assert fh.read() == week2_recall.render(res, extra, len(findings))


def test_recall_is_a_proper_fraction():
    res = week2_recall.measure(week2_recall.load_truth(), week2_recall.scan_samples())
    assert 0 < res["found"] <= res["expected"] and res["found_strict"] <= res["found"]


# ---------- second precision sample ----------

def _sheet(name):
    with open(os.path.join(ev.LABELS_DIR, name), encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def test_the_second_sample_is_independent_of_the_first():
    first = {(r["repo"], r["file"], r["line"]) for r in _sheet("precision_python.csv")}
    second = {(r["repo"], r["file"], r["line"]) for r in _sheet("precision_python_v2.csv")}
    assert len(second) == 30 and not (first & second)


def test_the_second_sample_is_fully_labelled_and_discloses_the_ai_labeller():
    rows = _sheet("precision_python_v2.csv")
    assert all(r["is_real_crypto"] in ("yes", "no") and r["notes"] for r in rows)
    assert {r["labeler"] for r in rows} == {"Claude (AI)"}


def test_the_precision_numbers_in_the_doc_match_the_sheets():
    first = ev.score_precision(_sheet("precision_python.csv"))["python"]
    second = ev.score_precision(_sheet("precision_python_v2.csv"))["python"]
    with open(os.path.join(ROOT, "docs", "python_precision_v2.md"), encoding="utf-8") as fh:
        text = fh.read()
    assert "%.1f%%" % (100 * first["precision"]) in text and "%.1f%%" % (100 * second["precision"]) in text
    assert re.search(r"\b%d of %d\b" % (second["real"], second["judged"]), text)


def test_the_sheet_scoring_matches_the_evaluate_py_method():
    rows = _sheet("precision_python_v2.csv")
    res = ev.score_precision(rows)["python"]
    assert res["sampled"] == res["judged"] == 30 and res["real"] == sum(r["is_real_crypto"] == "yes" for r in rows)
    assert week2_precision.NEW_SHEET.endswith("precision_python_v2.csv")
