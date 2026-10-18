"""Day 16: risk score, band and rank wired into the CBOM, the markdown and the risk report."""
import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import cbom  # noqa: E402
import quantum_mapper as qm  # noqa: E402
import risk  # noqa: E402
import scanner  # noqa: E402
from risk import RiskParams  # noqa: E402


@pytest.fixture(scope="module")
def fixture_mapped():
    res = scanner.scan(str(ROOT / "tests" / "lang_fixtures"))
    return [qm.map_finding(dict(f)) for f in res.findings]


@pytest.fixture(scope="module")
def doc(fixture_mapped):
    return cbom.build_cbom(fixture_mapped)


def test_every_entry_has_a_valid_risk_block(doc):
    assert cbom.validate_cbom(doc) == []
    for e in doc["entries"]:
        r = e["risk"]
        assert 0 <= r["score"] <= 100
        assert r["band"] == risk.band_of(r["score"])
        assert r["driver"].count(":") >= 1


def test_ranks_are_1_to_n_and_follow_score(doc):
    entries = sorted(doc["entries"], key=lambda e: e["risk"]["rank"])
    assert [e["risk"]["rank"] for e in entries] == list(range(1, len(entries) + 1))
    scores = [e["risk"]["score"] for e in entries]
    assert scores == sorted(scores, reverse=True)


def test_entry_score_is_its_riskiest_finding(doc, fixture_mapped):
    for e in doc["entries"]:
        group = [m for m in fixture_mapped
                 if m.get("project") == e["project"] and m.get("canonical_primitive") == e["primitive"]
                 and m.get("size_used_bits") == e["key_size_bits"]]
        assert e["risk"]["score"] == max(risk.score_finding(m)["score"] for m in group)


def test_build_is_deterministic(fixture_mapped):
    assert cbom.build_cbom(fixture_mapped) == cbom.build_cbom(copy.deepcopy(fixture_mapped))


def test_params_change_the_score_but_not_the_entries(fixture_mapped):
    lo = cbom.build_cbom(fixture_mapped, risk_params=RiskParams(sensitivity=0.0, shelf_life_years=1))
    hi = cbom.build_cbom(fixture_mapped, risk_params=RiskParams(sensitivity=1.0, shelf_life_years=30))
    assert [e["id"] for e in lo["entries"]] == [e["id"] for e in hi["entries"]]
    assert all(h["risk"]["score"] >= l["risk"]["score"] for l, h in zip(lo["entries"], hi["entries"]))
    assert any(h["risk"]["score"] > l["risk"]["score"] for l, h in zip(lo["entries"], hi["entries"]))
    assert hi["entries"][0]["risk"]["assumptions"]["sensitivity"] == 1.0


def test_validation_catches_bad_risk_blocks(doc):
    for mutate, word in [
        (lambda e: e["risk"].update(score=120), "risk.score"),
        (lambda e: e["risk"].update(band="Low" if e["risk"]["score"] >= 35 else "Critical"), "risk.band"),
        (lambda e: e["risk"].update(rank=0), "risk.rank"),
        (lambda e: e.pop("risk"), "risk"),
    ]:
        bad = copy.deepcopy(doc["entries"][0])
        mutate(bad)
        assert any(word in p for p in cbom.validate_entry(bad))


def test_validate_cbom_catches_wrong_rank_order(doc):
    bad = copy.deepcopy(doc)
    if len(bad["entries"]) < 2:
        pytest.skip("needs two entries")
    a, b = sorted(bad["entries"], key=lambda e: e["risk"]["rank"])[:2]
    if a["risk"]["score"] == b["risk"]["score"]:
        pytest.skip("tie")
    a["risk"]["rank"], b["risk"]["rank"] = b["risk"]["rank"], a["risk"]["rank"]
    assert any("order of risk score" in p for p in cbom.validate_cbom(bad))


def test_markdown_has_risk_column_and_ranking(doc):
    md = cbom.render_markdown(doc)
    assert "Risk (0-100)" in md and "## Risk ranking" in md
    first = sorted(doc["entries"], key=lambda e: e["risk"]["rank"])[0]
    assert "| 1 | %s |" % first["id"] in md


def test_schema_file_lists_risk_block():
    schema = json.loads((ROOT / "schemas" / "cbom.schema.json").read_text(encoding="utf-8"))
    items = schema["properties"]["entries"]["items"]
    assert "risk" in items["required"]
    assert set(items["properties"]["risk"]["required"]) == set(cbom.BLOCK_FIELDS["risk"])


def test_risk_module_and_cbom_use_the_same_qubit_formula():
    for n in (8, 512, 2048, 15360):
        assert risk._rsa_qubits(n) == cbom.shor_logical_qubits(n)


def test_committed_cbom_and_report_carry_risk():
    committed = json.loads((ROOT / "docs" / "cbom.json").read_text(encoding="utf-8"))
    assert cbom.validate_cbom(committed) == []
    assert all("risk" in e for e in committed["entries"])
    report = (ROOT / "docs" / "risk_report.md").read_text(encoding="utf-8")
    assert "## 8. Risk ranking (composite score)" in report


def test_regenerating_outputs_gives_no_diff(tmp_path):
    """Reports come from scripts, not from hand edits: a fresh run equals the committed files."""
    out_json, out_md, out_rep = tmp_path / "c.json", tmp_path / "c.md", tmp_path / "r.md"
    subprocess.run([sys.executable, str(ROOT / "src" / "cbom.py"), str(ROOT / "outputs" / "findings.json"),
                    "--facts", str(ROOT / "data" / "manual_facts.json"),
                    "--json", str(out_json), "--md", str(out_md), "--check"], check=True, cwd=ROOT,
                   capture_output=True)
    subprocess.run([sys.executable, str(ROOT / "generate_risk_report.py"), "--out", str(out_rep), "--force"],
                   check=True, cwd=ROOT, capture_output=True)
    norm = lambda p: p.read_bytes().replace(b"\r\n", b"\n")  # noqa: E731
    assert norm(out_json) == norm(ROOT / "docs" / "cbom.json")
    assert norm(out_md) == norm(ROOT / "docs" / "cbom.md")
    assert norm(out_rep) == norm(ROOT / "docs" / "risk_report.md")
