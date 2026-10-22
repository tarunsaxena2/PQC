"""Day 10: one scan_path call handles a mixed Python + Java + JS repo, and the
deploy files (entry point, config, light imports) are in place."""
from tests import APPTEST_TIMEOUT  # noqa: E402
import io
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import scan_service as svc  # noqa: E402
import scanner  # noqa: E402

DEMO = ROOT / "demo" / "sample_repo"


def rows(findings):
    return [(f["file"], f["line"], f["language"], f["primitive"], f["key_size"],
             tuple(f["flags"])) for f in findings]


def test_one_scan_path_call_covers_three_languages():
    findings = scanner.scan_path(str(DEMO))
    assert {f["language"] for f in findings} == {"python", "java", "javascript"}
    got = {(f["file"], f["line"], f["primitive"], f["key_size"]): f for f in findings}
    assert ("auth/keys.py", 12, "RSA", 1024) in got                    # alias + constant
    assert ("service/TokenService.java", 11, "RSA", 2048) in got       # static final
    assert ("web/session.js", 4, "ECC", 256) in got                    # named curve
    assert got[("web/session.js", 7, "SHA", None)]["flags"] == ["WEAK_HASH"]
    assert [f["flags"] for f in findings if f["line"] == 21
            and f["file"].endswith("TokenService.java")] == [["PKCS1_V15"]]


def test_result_is_sorted_and_deterministic():
    a = scanner.scan_path(str(DEMO))
    b = scanner.scan_path(str(DEMO))
    assert rows(a) == rows(b)
    keys = [(f["file"], f["line"], f["pattern_id"]) for f in a]
    assert keys == sorted(keys)


def test_every_finding_has_the_full_contract():
    from finding import REQUIRED_FIELDS
    for f in scanner.scan_path(str(DEMO)):
        assert set(REQUIRED_FIELDS) <= set(f)
        assert f["project"] == "sample_repo"


def test_zip_upload_gives_the_same_findings_as_the_folder():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(DEMO.rglob("*")):
            if p.is_file():
                z.write(p, "sample_repo/" + p.relative_to(DEMO).as_posix())
    from_zip = svc.scan_zip(buf.getvalue()).findings
    from_dir = scanner.scan_path(str(DEMO))
    strip = lambda L: [(f["file"].split("/", 1)[1], f["line"], f["primitive"], f["key_size"])
                       for f in L]
    assert strip(from_zip) == [(f["file"], f["line"], f["primitive"], f["key_size"]) for f in from_dir]


def test_streamlit_entry_point_and_demo_button():
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APPTEST_TIMEOUT).run()
    assert not at.exception
    next(b for b in at.button if b.key == "scan_demo").click().run()
    assert not at.exception
    assert len(at.dataframe) == 1 and len(at.dataframe[0].value) == 9
    assert any(m.label == "Findings" and m.value == "9" for m in at.metric)


def test_streamlit_config_matches_the_zip_limit():
    cfg = tomllib.loads((ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8"))
    assert cfg["server"]["maxUploadSize"] == 50
    assert cfg["browser"]["gatherUsageStats"] is False


def test_scan_path_does_not_pull_in_qiskit():
    """Cold start: the Scan page must not import the heavy simulator stack."""
    code = ("import sys; sys.path.insert(0, %r); import scan_service, scanner, ingest; "
            "bad = [m for m in ('qiskit', 'qiskit_aer', 'plotly') if m in sys.modules]; "
            "print(','.join(bad))" % str(ROOT / "src"))
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0 and out.stdout.strip() == ""


def test_requirements_lists_what_the_app_imports():
    req = (ROOT / "requirements.txt").read_text(encoding="utf-8-sig").lower()
    for pkg in ("streamlit", "pandas"):
        assert pkg in req
