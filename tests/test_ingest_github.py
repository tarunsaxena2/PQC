"""Day 22: GitHub URL download and pasted snippets. All offline (a fake opener stands in for the network);
the live check at the bottom runs only with PQC_LIVE_TESTS=1."""
from tests import APPTEST_TIMEOUT  # noqa: E402
import io
import os
import stat
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import ingest  # noqa: E402
import scan_service as svc  # noqa: E402
from ingest import IngestError, Limits  # noqa: E402

CODE = "from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n"


def make_zip(members, symlinks=()):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(name, data)
        for name, target in symlinks:
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(info, target)
    return buf.getvalue()


class FakeResp:
    def __init__(self, data, headers=None):
        self._buf, self.headers = io.BytesIO(data), headers or {}

    def read(self, n=-1):
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Endless(FakeResp):
    """A server that never stops sending."""

    def __init__(self):
        super().__init__(b"")
        self.sent = 0

    def read(self, n=-1):
        self.sent += 65536
        return b"x" * 65536


class FakeOpener:
    def __init__(self, routes):
        self.routes, self.requested = routes, []

    def open(self, request, timeout=None):
        self.requested.append(request.full_url)
        route = self.routes.get(request.full_url)
        if route is None:
            raise urllib.error.HTTPError(request.full_url, 404, "not found", {}, None)
        if isinstance(route, Exception):
            raise route
        return route() if callable(route) else FakeResp(route)


def url(owner, repo, ref="HEAD"):
    return "https://codeload.github.com/%s/%s/zip/%s" % (owner, repo, ref)


# ---------------------------------------------------------------------------
# URL parsing
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("text,expected", [
    ("https://github.com/pallets/click", ("pallets", "click", [None])),
    ("http://github.com/pallets/click/", ("pallets", "click", [None])),
    ("www.github.com/pallets/click.git", ("pallets", "click", [None])),
    ("pallets/click", ("pallets", "click", [None])),
    ("https://github.com/pallets/click?tab=readme#x", ("pallets", "click", [None])),
    ("https://github.com/o/r/tree/main", ("o", "r", ["main"])),
    ("https://github.com/o/r/tree/feature/x/src", ("o", "r", ["feature", "feature/x", "feature/x/src"])),
    ("https://github.com/o/r/commit/0123abc", ("o", "r", ["0123abc"])),
    ("  https://github.com/o/r.js  ", ("o", "r.js", [None])),
])
def test_parse_accepts(text, expected):
    assert ingest.parse_github_url(text) == expected


@pytest.mark.parametrize("text", [
    "", "   ", "github.com/onlyowner", "https://gitlab.com/o/r", "https://evil.com/github.com/o/r",
    "http://169.254.169.254/latest/meta-data", "file:///etc/passwd", "ftp://github.com/o/r",
    "https://github.com.evil.com/o/r", "https://github.com@evil.com/o/r", "https://github.com/o/r/blob/main/x.py",
    "https://github.com/o/r/tree/../x", "https://github.com/o/r/tree/-rf", "https://github.com/o/r/tree/a//b",
    "https://github.com/-bad/r", "https://github.com/o/..", "a b/c", pytest.param("x" * 400, id="400-chars"), pytest.param("o/r\x00", id="null-byte"),
    "https://github.com/o/r/tree/main\nhttps://evil.com",
])
def test_parse_rejects(text):
    with pytest.raises(IngestError):
        ingest.parse_github_url(text)


# ---------------------------------------------------------------------------
# download
# ---------------------------------------------------------------------------
def test_default_branch_uses_head_and_labels_the_repo():
    zbytes = make_zip({"r-abc/app.py": CODE})
    op = FakeOpener({url("o", "r"): zbytes})
    data, label = ingest.fetch_github_zip("https://github.com/o/r", opener=op)
    assert data == zbytes and label == "o/r" and op.requested == [url("o", "r")]


def test_branch_candidates_are_tried_shortest_first():
    zbytes = make_zip({"r-x/a.py": CODE})
    op = FakeOpener({url("o", "r", "feature/x"): zbytes})
    data, label = ingest.fetch_github_zip("https://github.com/o/r/tree/feature/x/src", opener=op)
    assert label == "o/r@feature/x"
    assert op.requested == [url("o", "r", "feature"), url("o", "r", "feature/x")]


def test_missing_repo_is_a_clear_error():
    with pytest.raises(IngestError, match="not found"):
        ingest.fetch_github_zip("o/missing", opener=FakeOpener({}))


@pytest.mark.parametrize("error,match", [
    (urllib.error.HTTPError("u", 403, "forbidden", {}, None), "limiting"),
    (urllib.error.HTTPError("u", 429, "slow down", {}, None), "limiting"),
    (urllib.error.HTTPError("u", 500, "boom", {}, None), "HTTP 500"),
    (urllib.error.URLError("name resolution failed"), "Could not download"),
    (TimeoutError("timed out"), "Could not download"),
])
def test_network_problems_become_ingest_errors(error, match):
    with pytest.raises(IngestError, match=match):
        ingest.fetch_github_zip("o/r", opener=FakeOpener({url("o", "r"): error}))


def test_declared_size_over_the_limit_is_refused_before_reading():
    resp = FakeResp(b"zip", {"Content-Length": str(60 * 2**20)})
    with pytest.raises(IngestError, match="larger than 50 MB"):
        ingest.fetch_github_zip("o/r", opener=FakeOpener({url("o", "r"): lambda: resp}))


def test_endless_download_is_cut_off_while_streaming():
    resp = Endless()
    with pytest.raises(IngestError, match="larger than 1 MB"):
        ingest.fetch_github_zip("o/r", limits=Limits(max_zip_bytes=2**20), opener=FakeOpener({url("o", "r"): lambda: resp}))
    assert resp.sent <= 2**20 + 65536                      # stopped right after the limit


def test_slow_download_hits_the_deadline():
    with pytest.raises(IngestError, match="longer than"):
        ingest.fetch_github_zip("o/r", opener=FakeOpener({url("o", "r"): make_zip({"a.py": CODE})}), deadline=-1)


def test_redirects_may_only_go_to_github_over_https():
    h = ingest._GitHubRedirects()
    req = urllib.request.Request("https://github.com/o/r/archive/HEAD.zip")
    for bad in ("https://evil.com/x.zip", "http://codeload.github.com/o/r/zip/HEAD", "https://169.254.169.254/",
                "https://codeload.github.com.evil.com/x", "file:///etc/passwd"):
        with pytest.raises(IngestError, match="unexpected address"):
            h.redirect_request(req, None, 302, "Found", {}, bad)
    ok = h.redirect_request(req, io.BytesIO(b""), 302, "Found", {}, "https://codeload.github.com/o/r/zip/abc")
    assert ok is not None


def test_only_the_fixed_host_is_ever_requested():
    op = FakeOpener({url("o", "r"): make_zip({"a.py": CODE})})
    ingest.fetch_github_zip("https://github.com/o/r", opener=op)
    assert all(u.startswith("https://codeload.github.com/") for u in op.requested)


# ---------------------------------------------------------------------------
# download + scan, and the same safety checks as an upload
# ---------------------------------------------------------------------------
def test_scan_github_finds_the_rsa_key():
    op = FakeOpener({url("o", "r"): make_zip({"r-abc/app.py": CODE, "r-abc/node_modules/x.py": CODE})})
    res, label = svc.scan_github("o/r", opener=op)
    assert label == "o/r" and res.files_scanned == 1
    assert [(f["primitive"], f["key_size"]) for f in res.findings] == [("RSA", None), ("RSA", 2048)]   # import + generate
    assert {f["file"] for f in res.findings} == {"r-abc/app.py"}


def test_github_zip_with_a_symlink_is_scanned_without_it(tmp_path):
    zbytes = make_zip({"r-abc/app.py": CODE}, symlinks=[("r-abc/LICENSE.txt", "../../etc/passwd")])
    res, _ = svc.scan_github("o/r", opener=FakeOpener({url("o", "r"): zbytes}))
    assert len(res.findings) == 2 and {f["file"] for f in res.findings} == {"r-abc/app.py"}
    assert ingest.safe_extract_zip(zbytes, tmp_path, symlinks="skip") == 1
    assert not (tmp_path / "r-abc" / "LICENSE.txt").exists() and not os.path.islink(tmp_path / "r-abc" / "LICENSE.txt")


def test_a_symlink_in_a_manual_upload_is_still_rejected(tmp_path):
    zbytes = make_zip({"a.py": CODE}, symlinks=[("link", "/etc/passwd")])
    with pytest.raises(IngestError, match="Symlink"):
        ingest.safe_extract_zip(zbytes, tmp_path)


def test_skip_mode_still_checks_names_of_symlink_members(tmp_path):
    zbytes = make_zip({"a.py": CODE}, symlinks=[("../evil", "x")])
    with pytest.raises(IngestError, match="zip-slip"):
        ingest.safe_extract_zip(zbytes, tmp_path, symlinks="skip")


@pytest.mark.parametrize("members,match", [
    ({"../evil.py": CODE}, "zip-slip"),
    ({"/abs.py": CODE}, "absolute"),
    ({"big.txt": b"0" * (3 * 2**20)}, "ratio"),
])
def test_malicious_github_zip_is_rejected(members, match):
    op = FakeOpener({url("o", "r"): make_zip(members)})
    with pytest.raises(IngestError, match=match):
        svc.scan_github("o/r", opener=op)


def test_too_many_files_from_github():
    op = FakeOpener({url("o", "r"): make_zip({"f%d.py" % i: "x=1" for i in range(30)})})
    with pytest.raises(IngestError, match="Too many files"):
        svc.scan_github("o/r", limits=Limits(max_files=10), opener=op)


def test_not_a_zip_from_github():
    with pytest.raises(IngestError, match="not a valid zip"):
        svc.scan_github("o/r", opener=FakeOpener({url("o", "r"): b"<html>rate limited</html>"}))


# ---------------------------------------------------------------------------
# pasted snippets
# ---------------------------------------------------------------------------
JAVA = ('import java.security.*;\npublic class A {\n  void f() throws Exception {\n'
        '    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n    g.initialize(2048);\n  }\n}\n')
JS = "const crypto = require('crypto');\ncrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n"
TS = "import crypto from 'crypto';\nexport function k(n: number): void { crypto.generateKeyPairSync('rsa', { modulusLength: n }); }\n"


@pytest.mark.parametrize("text,language", [(CODE, "Python"), (JAVA, "Java"), (JS, "JavaScript"), (TS, "TypeScript"),
                                           ("x = 1\n", "Python")])
def test_language_guess(text, language):
    assert ingest.guess_language(text) == language


@pytest.mark.parametrize("text,language,expected", [(CODE, "Auto-detect", "python"), (JAVA, "Auto-detect", "java"),
                                                    (JS, "Auto-detect", "javascript"), (JS, "JavaScript", "javascript"),
                                                    (CODE, "Python", "python")])
def test_scan_snippet_finds_rsa_in_each_language(text, language, expected):
    res = svc.scan_snippet(text, language)
    assert [(f["language"], f["primitive"]) for f in res.findings][:1] == [(expected, "RSA")]


def test_snippet_file_names(tmp_path):
    assert os.path.basename(ingest.write_snippet(CODE, "Python", str(tmp_path))) == "snippet.py"
    assert os.path.basename(ingest.write_snippet(JAVA, "Java", str(tmp_path))) == "Snippet.java"
    assert os.path.basename(ingest.write_snippet(TS, "Auto-detect", str(tmp_path))) == "snippet.ts"


# explicit ids: a 200 KB parameter would become the test name, and Windows cannot hold an environment variable
# (pytest stores the current test name in one) longer than 32,767 characters
@pytest.mark.parametrize("text,match", [
    pytest.param("", "Paste some code", id="empty"),
    pytest.param("  \n ", "Paste some code", id="blank"),
    pytest.param("a\x00b", "null byte", id="null-byte"),
    pytest.param("x" * (ingest.MAX_SNIPPET_BYTES + 1), "larger than", id="too-large"),
])
def test_bad_snippets_are_rejected(tmp_path, text, match):
    with pytest.raises(IngestError, match=match):
        ingest.write_snippet(text, "Python", str(tmp_path))


def test_snippet_with_a_path_like_language_cannot_escape(tmp_path):
    path = ingest.write_snippet(CODE, "../../evil", str(tmp_path / "d"))
    assert os.path.dirname(path) == str(tmp_path / "d")


def test_pasted_code_is_never_executed(tmp_path):
    marker = tmp_path / "ran.txt"
    evil = "import os\nos.makedirs(%r)\nfrom Crypto.PublicKey import RSA\nRSA.generate(2048)\n" % str(marker)
    svc.scan_snippet(evil, "Python")
    assert not marker.exists()


# ---------------------------------------------------------------------------
# the page
# ---------------------------------------------------------------------------
def test_scan_page_has_the_new_tabs_and_scans_a_snippet():
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APPTEST_TIMEOUT).run()
    assert not at.exception
    assert [t.label for t in at.tabs][:5] == ["GitHub URL", "Upload zip", "Paste snippet", "Local folder", "Try demo repo"]
    keys = {b.key for b in at.button}
    assert {"scan_github", "scan_snippet", "scan_zip", "scan_folder", "scan_demo"} <= keys
    next(t for t in at.text_area if t.key == "snippet_code").input(CODE).run()
    next(b for b in at.button if b.key == "scan_snippet").click().run()
    assert not at.exception and len(at.dataframe) == 1
    assert any(m.label == "Findings" and m.value == "2" for m in at.metric)


def test_scan_page_shows_an_error_for_a_bad_github_url():
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APPTEST_TIMEOUT).run()
    next(t for t in at.text_input if t.key == "github_url").input("https://evil.com/x/y").run()
    next(b for b in at.button if b.key == "scan_github").click().run()
    assert not at.exception and any("Only public github.com" in e.value for e in at.error)


@pytest.mark.skipif(os.environ.get("PQC_LIVE_TESTS") != "1", reason="live network test: set PQC_LIVE_TESTS=1")
def test_live_public_repo():
    res, label = svc.scan_github("https://github.com/pyca/pynacl")
    assert label == "pyca/pynacl" and res.files_scanned > 100 and res.findings
