"""Day 23: progress callbacks, st.cache_data, and a GitHub scan that stays in the session across pages."""
from tests import APPTEST_TIMEOUT  # noqa: E402
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import ingest  # noqa: E402
import scan_service as svc  # noqa: E402
from ingest import IngestError  # noqa: E402
from tests.test_ingest_github import CODE, FakeOpener, make_zip, url as codeload  # noqa: E402

st = pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

PAGES = {"findings": "src/pqcweb/page_findings.py", "cbom": "src/pqcweb/page_cbom.py",
         "roadmap": "src/pqcweb/page_roadmap.py"}


@pytest.fixture(autouse=True)
def fresh_cache():
    st.cache_data.clear()
    yield
    st.cache_data.clear()


# ---------------------------------------------------------------------------
# progress
# ---------------------------------------------------------------------------
def test_github_scan_reports_progress_from_download_to_done():
    seen = []
    op = FakeOpener({codeload("o", "r"): make_zip({"r-abc/app.py": CODE})})
    res, label = svc.scan_github("o/r", opener=op, progress=lambda f, t: seen.append((f, t)))
    fractions = [f for f, _ in seen]
    assert fractions == sorted(fractions) and fractions[-1] == 1.0 and all(0 <= f <= 1 for f in fractions)
    texts = [t for _, t in seen]
    assert texts[0].startswith("Downloading... ") and any(t.startswith("Scanning 1 files") for t in texts)
    assert texts[-1] == "Done: 2 findings" and len(res.findings) == 2


def test_download_bar_moves_with_the_bytes_but_stays_under_half():
    big = make_zip({"a.bin": os.urandom(600_000)})
    seen = []
    svc.download_github("o/r", opener=FakeOpener({codeload("o", "r"): big}), progress=lambda f, t: seen.append(f))
    assert seen and all(0 < f < 0.5 for f in seen) and seen == sorted(seen)


def test_progress_is_optional():
    op = FakeOpener({codeload("o", "r"): make_zip({"a.py": CODE})})
    res, label = svc.scan_github("o/r", opener=op)
    assert label == "o/r" and len(res.findings) == 2


# ---------------------------------------------------------------------------
# st.cache_data
# ---------------------------------------------------------------------------
def _count_scans(monkeypatch):
    calls = []
    real = svc.scan_zip
    monkeypatch.setattr(svc, "scan_zip", lambda *a, **k: calls.append(1) or real(*a, **k))
    return calls


def test_same_zip_is_scanned_once(monkeypatch):
    from pqcweb import common
    calls = _count_scans(monkeypatch)
    data = make_zip({"app.py": CODE, "n.txt": "cache-test-1"})
    first, second = common.cached_scan_zip(data), common.cached_scan_zip(data)
    assert len(calls) == 1 and len(first.findings) == len(second.findings) == 2
    common.cached_scan_zip(make_zip({"app.py": CODE, "n.txt": "cache-test-2"}))
    assert len(calls) == 2


def test_rejected_zip_is_not_cached(monkeypatch):
    from pqcweb import common
    calls = _count_scans(monkeypatch)
    bad = make_zip({"../evil.py": CODE})
    for _ in range(2):
        with pytest.raises(IngestError, match="zip-slip"):
            common.cached_scan_zip(bad)
    assert len(calls) == 2


def test_same_snippet_is_scanned_once(monkeypatch):
    from pqcweb import common
    calls = []
    real = svc.scan_snippet
    monkeypatch.setattr(svc, "scan_snippet", lambda *a, **k: calls.append(1) or real(*a, **k))
    common.cached_scan_snippet(CODE, "Python")
    common.cached_scan_snippet(CODE, "Python")
    common.cached_scan_snippet(CODE, "Auto-detect")
    assert len(calls) == 2


# ---------------------------------------------------------------------------
# the Scan page and the session
# ---------------------------------------------------------------------------
@pytest.fixture
def github_app(monkeypatch):
    """The real app with the network replaced by one fake repository. fetches counts the downloads."""
    fetches = []
    zbytes = make_zip({"r-abc/app.py": CODE, "r-abc/web/k.js": "const crypto = require('crypto');\n"
                       "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n"})

    def fake_fetch(text, limits=None, opener=None, progress=None, **kw):
        owner, repo, refs = ingest.parse_github_url(text)           # the real parser still runs
        fetches.append(text)
        if progress:
            progress(len(zbytes) // 2, 50 * 2 ** 20)
            progress(len(zbytes), 50 * 2 ** 20)
        return zbytes, "%s/%s%s" % (owner, repo, "@" + refs[0] if refs[0] else "")

    monkeypatch.setattr(svc, "fetch_github_zip", fake_fetch)
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APPTEST_TIMEOUT).run()
    assert not at.exception
    return at, fetches


def scan(at, text):
    next(t for t in at.text_input if t.key == "github_url").input(text).run()
    next(b for b in at.button if b.key == "scan_github").click().run()


def test_github_scan_stays_in_the_session_across_pages(github_app):
    at, fetches = github_app
    scan(at, "https://github.com/o/r/tree/main")
    assert not at.exception and not at.error
    assert at.session_state["scan_label"] == "o/r@main" and len(at.session_state["scan_result"].findings) == 3
    assert any(m.label == "Findings" and m.value == "3" for m in at.metric)
    for name, page in PAGES.items():
        at.switch_page(page).run()
        assert not at.exception, name
        assert not any("No scan yet" in i.value for i in at.info), name          # the scan is still there
    at.switch_page(PAGES["findings"]).run()
    assert len(at.dataframe) >= 1 and len(at.dataframe[0].value) == 3
    assert len(fetches) == 1


def test_scanning_the_same_repository_again_is_served_from_the_session(github_app):
    at, fetches = github_app
    scan(at, "o/r")
    next(b for b in at.button if b.key == "scan_github").click().run()
    assert len(fetches) == 1 and at.session_state["scan_label"] == "o/r (cached)"
    scan(at, "https://github.com/o/r.git")                       # another spelling of the same repository
    assert len(fetches) == 1
    scan(at, "o/other")                                          # a different repository downloads again
    assert len(fetches) == 2 and at.session_state["scan_label"] == "o/other"


def test_cached_result_expires(github_app, monkeypatch):
    from pqcweb import common
    at, fetches = github_app
    scan(at, "o/r")
    monkeypatch.setattr(common, "GITHUB_CACHE_SECONDS", 0)
    next(b for b in at.button if b.key == "scan_github").click().run()
    assert len(fetches) == 2


def test_session_cache_keeps_at_most_five_repositories(github_app):
    at, fetches = github_app
    for i in range(7):
        scan(at, "o/repo%d" % i)
    assert len(at.session_state["gh_cache"]) == 5 and len(fetches) == 7
    assert ("o", "repo0", (None,)) not in at.session_state["gh_cache"]


def test_a_failed_scan_keeps_the_previous_result(github_app, monkeypatch):
    at, _ = github_app
    scan(at, "o/r")
    before = at.session_state["scan_label"]
    scan(at, "https://evil.com/x/y")
    assert not at.exception and any("Only public github.com" in e.value for e in at.error)
    assert at.session_state["scan_label"] == before
    monkeypatch.setattr(svc, "fetch_github_zip", lambda *a, **k: (_ for _ in ()).throw(IngestError("GitHub is limiting requests")))
    scan(at, "o/fresh")
    assert any("limiting" in e.value for e in at.error) and at.session_state["scan_label"] == before


def test_demo_button_and_snippet_still_fill_the_session():
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APPTEST_TIMEOUT).run()
    next(b for b in at.button if b.key == "scan_demo").click().run()
    assert at.session_state["scan_label"] == "demo repo"
    next(t for t in at.text_area if t.key == "snippet_code").input(CODE).run()
    next(b for b in at.button if b.key == "scan_snippet").click().run()
    assert at.session_state["scan_label"] == "pasted snippet" and len(at.session_state["scan_result"].findings) == 2
