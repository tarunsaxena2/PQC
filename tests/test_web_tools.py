"""Week 4 tools: the evaluation numbers, the README inserter and the Docker files."""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import apply_readme_sections as ars  # noqa: E402
import web_evaluation_charts as wec  # noqa: E402


def test_wilson_interval_contains_the_point_and_is_ordered():
    lo, hi = wec.wilson(24, 30)
    assert lo < 24 / 30 < hi and 0 <= lo and hi <= 1
    assert wec.wilson(0, 0) == (0.0, 0.0)


def test_precision_reads_the_sheet_and_names_the_labeler():
    p = wec.read_precision()
    assert p["judged"] == 30 and 0 < p["real"] <= 30
    assert p["labelers"]


def test_patch_summary_is_read_from_the_benchmark():
    t = wec.read_patch()
    assert t["passed"] <= t["ran"] <= t["cases"]


def test_numbers_table_matches_the_committed_docs(tmp_path):
    d = wec.collect()
    path = wec.write_table(d, str(tmp_path / "t.md"))
    text = open(path, encoding="utf-8").read()
    py = open(os.path.join(ROOT, "docs", "python_precision_v2.md"), encoding="utf-8").read()
    rc = open(os.path.join(ROOT, "docs", "recall_python.md"), encoding="utf-8").read()
    assert "%.1f%%" % (100.0 * d["precision"]["real"] / d["precision"]["judged"]) in text
    assert "80.0%" in py and "80.0%" in text           # the two documents must not disagree
    v1 = "%.1f%%" % (100.0 * d["recall"]["found"] / d["recall"]["expected"])
    assert v1 in rc and v1 in text                     # recall_python.md and the numbers table say the same
    assert "AI" in text                                   # AI labels are disclosed


def test_charts_are_written(tmp_path):
    pytest.importorskip("matplotlib")
    files = wec.write_charts(wec.collect(), str(tmp_path))
    assert len(files) == 3 and all(os.path.getsize(f) > 1000 for f in files)


def test_readme_inserter_is_idempotent_and_keeps_the_rest():
    readme = "# Title\n\ntext\n"
    once = ars.merged(readme, "NEW")
    twice = ars.merged(once, "NEW")
    assert once == twice and once.startswith("# Title\n\ntext") and "NEW" in once
    changed = ars.merged(once, "NEWER")
    assert "NEWER" in changed and "NEW\n" not in changed.replace("NEWER", "")


def test_compose_and_dockerfiles_agree():
    yaml = pytest.importorskip("yaml")
    compose = yaml.safe_load(open(os.path.join(ROOT, "docker-compose.yml"), encoding="utf-8"))
    assert set(compose["services"]) == {"backend", "frontend"}
    assert compose["services"]["frontend"]["depends_on"]["backend"]["condition"] == "service_healthy"
    nginx = open(os.path.join(ROOT, "frontend", "nginx.conf"), encoding="utf-8").read()
    assert "proxy_pass http://backend:8000/" in nginx             # the service name in compose
    entry = open(os.path.join(ROOT, "docker", "backend-entrypoint.sh"), encoding="utf-8").read()
    assert "backend.main:app" in entry and "backend.seed" in entry
    req = open(os.path.join(ROOT, "requirements-docker.txt"), encoding="utf-8").read()
    for pkg in ("kyber-py", "dilithium-py", "reportlab", "pytest"):
        assert pkg in req
