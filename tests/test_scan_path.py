import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import scanner  # noqa: E402

TARGETS = ROOT / "data" / "targets"
needs_targets = pytest.mark.skipif(
    not TARGETS.is_dir() or not any(TARGETS.iterdir()),
    reason="clone the target repos first (git submodule update --init)")


@needs_targets
def test_scan_matches_scan_path_on_real_targets():
    targets = ROOT / "data" / "targets"
    dirs = sorted(p for p in targets.iterdir() if p.is_dir())
    assert dirs
    for d in dirs:
        assert scanner.scan(str(d)).findings == scanner.scan_path(str(d))


def test_skips_ignored_dirs(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.py").write_text("import rsa\n")
    (tmp_path / "a.py").write_text("x = 1\n")
    res = scanner.scan(str(tmp_path))
    assert res.files_scanned == 1


def test_skips_minified_and_oversized(tmp_path):
    (tmp_path / "lib.min.js").write_text("var a=1;")
    (tmp_path / "big.py").write_text("x = 1\n" * 50)
    res = scanner.scan(str(tmp_path), scanner.ScanOptions(max_file_bytes=10))
    assert res.files_scanned == 0
    assert res.files_skipped == 2


def test_missing_path_reports_error(tmp_path):
    res = scanner.scan(str(tmp_path / "nope"))
    assert res.errors and res.findings == []


@needs_targets
def test_findings_carry_contract_fields():
    targets = ROOT / "data" / "targets"
    from finding import REQUIRED_FIELDS
    need = set(REQUIRED_FIELDS)
    total = 0
    for d in sorted(p for p in targets.iterdir() if p.is_dir()):
        for f in scanner.scan(str(d)).findings:
            assert need <= set(f), need - set(f)
            assert isinstance(f["flags"], list)
            total += 1
    assert total > 0


@needs_targets
def test_golden_findings_unchanged():
    """The 31 known findings must keep appearing (guard for the AST refactor)."""
    import json
    golden = sorted(tuple(x) for x in json.load(open(ROOT / "tests" / "golden_findings.json")))
    got = []
    for d in sorted(p for p in TARGETS.iterdir() if p.is_dir()):
        for f in scanner.scan(str(d)).findings:
            got.append((f["file"], f["line"], f["pattern_id"], f["primitive"]))
    assert len(golden) == 31
    assert sorted(got) == golden
