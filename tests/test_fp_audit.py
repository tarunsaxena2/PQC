"""Week 1, Day 5: the Python false-positive audit stays consistent with the precision sheet it is built from."""
import csv
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHEET = ROOT / "data" / "labels" / "precision_python.csv"
AUDIT = ROOT / "data" / "labels" / "audit_python_fp.csv"
DOC = ROOT / "docs" / "python_fp_audit.md"

CATEGORIES = {"import-only", "type-check", "wrong-primitive-pow", "wrong-primitive-wrapper",
              "wrong-primitive-modinv", "non-crypto-lookalike", "reference-no-call"}
FIX_KINDS = {"drop", "relabel", "review"}


def _read(path):
    with open(path, encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _flagged_line(context):
    for line in context.split("\n"):
        if line.startswith(">"):
            return re.sub(r"^>\s*\d+: ?", "", line).strip()
    return ""


def test_there_are_twenty_rows_with_unique_ids():
    audit = _read(AUDIT)
    assert len(audit) == 20
    assert [a["audit_id"] for a in audit] == ["A%02d" % i for i in range(1, 21)]
    assert len({a["sample_id"] for a in audit}) == 20


def test_every_row_matches_the_precision_sheet():
    sheet = {r["id"]: r for r in _read(SHEET)}
    for a in _read(AUDIT):
        s = sheet[a["sample_id"]]
        assert (a["repo"], a["file"], a["line"], a["rule_id"], a["primitive"]) == \
               (s["repo"], s["file"], s["line"], s["pattern_id"], s["primitive"]), a["sample_id"]
        assert a["label_in_sheet"] == s["is_real_crypto"], a["sample_id"]
        assert a["flagged_line"] == _flagged_line(s["context"])[:160], a["sample_id"]


def test_every_finding_the_sheet_calls_wrong_is_in_the_audit():
    wrong = {r["id"] for r in _read(SHEET) if r["is_real_crypto"] == "no"}
    assert len(wrong) == 18
    assert wrong <= {a["sample_id"] for a in _read(AUDIT)}


def test_rows_labelled_yes_are_only_the_marked_review_cases():
    extra = [a for a in _read(AUDIT) if a["label_in_sheet"] == "yes"]
    assert len(extra) == 2
    assert all(a["fix_kind"] == "review" and a["category"] == "reference-no-call" for a in extra)


def test_categories_and_fix_kinds_are_from_the_fixed_lists_and_have_a_reason():
    for a in _read(AUDIT):
        assert a["category"] in CATEGORIES and a["fix_kind"] in FIX_KINDS
        assert len(a["reason"]) > 20
        assert a["still_fires_today"] == "yes"


def test_the_human_review_column_exists_and_is_not_faked():
    rows = _read(AUDIT)
    assert "reviewed_by_human" in rows[0]
    assert all(a["reviewed_by_human"] in ("", "yes", "no", "unsure") for a in rows)


def test_the_doc_lists_every_row_and_says_the_labels_are_ai_made():
    text = DOC.read_text(encoding="utf-8")
    assert all(a["audit_id"] in text for a in _read(AUDIT))
    assert "written by an AI" in text and "reviewed_by_human" in text
    assert "%%" not in text


def test_the_doc_counts_match_the_csv():
    audit = _read(AUDIT)
    text = DOC.read_text(encoding="utf-8")
    drop = sum(a["fix_kind"] == "drop" for a in audit)
    relabel = sum(a["fix_kind"] == "relabel" for a in audit)
    review = sum(a["fix_kind"] == "review" for a in audit)
    assert "%d of the 20 are `drop`" % drop in text
    assert "%d are `relabel`" % relabel in text and "%d are `review`" % review in text
    wrong_rule = sum(a["category"].startswith("wrong-primitive") for a in audit)
    assert "wrong rule is %d" % wrong_rule in text
