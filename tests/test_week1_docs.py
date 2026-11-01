"""Document numbers must match the code and data (Phase 2, Week 1, Day 5)."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE, VIDEO = "Final-Year-project-part1", "Secure-Video-Steganography"


def _findings():
    return json.loads((ROOT / "outputs" / "findings.json").read_text(encoding="utf-8"))


def _doc(name):
    return (ROOT / "docs" / name).read_text(encoding="utf-8")


def test_risk_model_section_2_matches_findings():
    text = _doc("risk_model.md")
    section = text.split("## 2. What is scored")[1].split("## 3.")[0]
    projects = _findings()["projects"]
    for name in (IMAGE, VIDEO):
        row = re.search(rf"\|\s*{re.escape(name)}[^|]*\|\s*([0-9a-f]{{7,40}})\s*\|\s*(\d+)\s*\|", section)
        assert row, f"no table row for {name}"
        commit, count = row.group(1), int(row.group(2))
        assert projects[name]["commit"].startswith(commit)
        assert projects[name]["total_findings"] == count
    assert _findings()["total_findings"] == 31


def test_no_about_8_bits_wording_left():
    for path in (ROOT / "docs").glob("*.md"):
        if path.name == "consistency_review.md":      # that file quotes the error it reports
            continue
        assert "about 8 bits" not in path.read_text(encoding="utf-8"), path.name


def test_risk_report_has_no_32_bit_modulus_row():
    text = _doc("risk_report.md")
    assert not re.search(r"\|\s*32\s*bits?\s*\|", text)
    assert not re.search(r"\|\s*Final-Year-project-part1\s*\|\s*32\s*\|", text)


def test_pytest_is_in_the_dev_requirements():
    lines = (ROOT / "requirements-dev.txt").read_text(encoding="utf-8").lower().splitlines()
    assert any(line.startswith("pytest") for line in lines)
