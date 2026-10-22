"""Day 25: patches made during the scan, the Patches page (diff viewer, verified badge, downloads), the qubit
calculator linked to findings, and the About page."""
from tests import APPTEST_TIMEOUT  # noqa: E402
import io
import os
import pickle
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "notebook"))
import ingest  # noqa: E402
import java_check  # noqa: E402
import js_check  # noqa: E402
import patch_core as core  # noqa: E402
import patch_export as px  # noqa: E402
import patcher  # noqa: E402
import risk  # noqa: E402
import scan_service as svc  # noqa: E402
from tests.test_ingest_github import make_zip  # noqa: E402

st = pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

DEMO = ROOT / "demo" / "sample_repo"
FIXTURES_JS = ROOT / "tests" / "lang_fixtures" / "js"
FIXTURES_JAVA = ROOT / "tests" / "lang_fixtures" / "java"
PATCHES_PAGE, FINDINGS_PAGE, SHOR_PAGE = ("src/pqcweb/page_patches.py", "src/pqcweb/page_findings.py",
                                          "src/pqcweb/page_shor.py")
HAS_GIT = shutil.which("git") is not None
MD5_PY = "import hashlib\n\ndef fp(data):\n    return hashlib.md5(data).hexdigest()\n"
SHA1_JS = "const crypto = require('crypto');\nfunction h(d) { return crypto.createHash('sha1').update(d).digest('hex'); }\n"


@pytest.fixture(scope="module")
def demo():
    return svc.scan_folder(str(DEMO))


def fake_patch(**kw):
    base = dict(finding_id="p:f.py:1", file="f.py", line=1, language="python", primitive="SHA", purpose="hash")
    base.update(kw)
    return core.Patch(**base)


# ---------------------------------------------------------------------------
# patches made during the scan
# ---------------------------------------------------------------------------
def test_every_finding_gets_one_patch_and_the_originals_are_kept(demo):
    assert len(demo.patches) == len(demo.findings) == 9
    assert [p.finding_id for p in demo.patches] == [patcher.finding_id(f) for f in demo.findings]
    generated = [p for p in demo.patches if p.status == "generated"]
    assert {(p.file, p.line) for p in generated} == {("auth/keys.py", 16), ("web/session.js", 7)}
    assert set(demo.sources) == {"auth/keys.py", "web/session.js"}
    assert all(p.new_source == "" for p in demo.patches)                       # kept small: rebuilt on demand
    assert all(p.notes for p in demo.patches if p.status != "generated")        # every refusal says why


def test_a_time_limit_stops_patch_generation_with_a_note(tmp_path):
    (tmp_path / "a.py").write_text(MD5_PY, encoding="utf-8")
    res = svc.scan_folder(str(tmp_path))
    svc.build_patches(res, str(tmp_path), budget=-1)
    assert len(res.patches) == len(res.findings) >= 1
    assert all(p.status == "unsupported" and "time limit" in p.notes[0] for p in res.patches)
    assert res.sources == {}


def test_a_patch_failure_never_fails_the_scan(tmp_path, monkeypatch):
    (tmp_path / "a.py").write_text(MD5_PY, encoding="utf-8")
    monkeypatch.setattr(patcher, "generate_patches", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    res = svc.scan_folder(str(tmp_path))
    assert res.findings and res.patches == [] and any("patch generation failed: boom" in e for e in res.errors)


def test_the_kept_originals_are_capped(tmp_path, monkeypatch):
    (tmp_path / "a.py").write_text(MD5_PY, encoding="utf-8")
    monkeypatch.setattr(svc, "MAX_SOURCES_BYTES", 5)
    res = svc.scan_folder(str(tmp_path))
    assert res.sources == {} and any(p.status == "generated" for p in res.patches)
    diff, skipped = px.combined_diff(res.patches, res.sources)
    assert diff == "" and skipped and "not kept" in skipped[0][1]


def test_snippets_zips_and_pickles_carry_their_patches():
    res = svc.scan_snippet(SHA1_JS, "JavaScript")
    assert [p.status for p in res.patches] == ["generated"] and "snippet.js" in res.sources
    zbytes = make_zip({"repo/a.py": MD5_PY, "repo/web/b.js": SHA1_JS})
    zres = svc.scan_zip(zbytes)                                                  # the temp folder is gone by now
    assert {p.file for p in zres.patches if p.status == "generated"} == {"repo/a.py", "repo/web/b.js"}
    diff, skipped = px.combined_diff(zres.patches, zres.sources)
    assert "sha256" in diff and not skipped
    again = pickle.loads(pickle.dumps(zres))                                     # st.cache_data pickles results
    assert [p.diff for p in again.patches] == [p.diff for p in zres.patches] and again.sources == zres.sources


# ---------------------------------------------------------------------------
# verifying and the badge
# ---------------------------------------------------------------------------
def test_verify_one_rebuilds_the_patched_file_and_drops_it_again(demo):
    py = next(p for p in demo.patches if p.status == "generated" and p.file == "auth/keys.py")
    assert px.badge(py) == "Not verified"
    px.verify_one(py, demo.sources)
    assert px.badge(py) == "Executed" and py.verified and py.new_source == ""
    assert px.is_verified(py)


def test_verify_without_the_original_says_so():
    p = fake_patch(status="generated", edits=[[1, 1, "x"]], after="x")
    px.verify_one(p, {})
    assert p.verified is False and px.badge(p) == "Not verified" and "not kept" in p.verification["detail"]


def test_verify_all_reports_progress(demo):
    seen = []
    px.verify_all(demo.patches, demo.sources, progress=lambda i, n, p: seen.append((i, n)))
    assert seen == [(1, 2), (2, 2)] and all(px.badge(p) != "Not verified" for p in demo.patches if p.status == "generated")


@pytest.mark.parametrize("p,label", [
    (fake_patch(status="unsupported"), "No patch"),
    (fake_patch(status="generated"), "Not verified"),
    (fake_patch(status="generated", verified=True, verification={"method": "template round-trip", "syntax": True,
                                                                 "minimal_change": True, "roundtrip": True}), "Executed"),
    (fake_patch(status="generated", verification={"method": "template round-trip", "syntax": True,
                                                  "minimal_change": True, "roundtrip": None}), "Syntax-verified"),
    (fake_patch(status="generated", verification={"method": "x", "level": "executed", "syntax": True,
                                                  "minimal_change": True, "roundtrip": True}), "Executed"),
    (fake_patch(status="generated", verification={"method": "x", "level": "syntax", "syntax": True,
                                                  "minimal_change": True, "roundtrip": None}), "Syntax-verified"),
    (fake_patch(status="generated", verification={"method": "x", "level": "none", "syntax": None}),
     "Not verified (a tool is missing)"),
    (fake_patch(status="generated", verification={"method": "x", "syntax": False}),
     "Failed: the patched code does not parse"),
    (fake_patch(status="generated", verification={"method": "x", "syntax": True, "roundtrip": False}),
     "Failed: the round-trip test"),
    (fake_patch(status="generated", verification={"method": "x", "syntax": True, "roundtrip": True,
                                                  "minimal_change": False}), "Failed: it changes more than the finding"),
])
def test_badge_labels(p, label):
    assert px.badge(p) == label


# ---------------------------------------------------------------------------
# merging, diffs, bundle
# ---------------------------------------------------------------------------
def test_two_patches_in_one_file_are_merged_and_a_clash_is_left_out():
    src = "a\nb\nc\n"
    p1 = fake_patch(finding_id="1", status="generated", edits=[[1, 1, "A"]], imports=["import x"])
    p2 = fake_patch(finding_id="2", status="generated", edits=[[3, 3, "C"]])
    p3 = fake_patch(finding_id="3", status="generated", edits=[[1, 1, "other"]])
    texts, skipped = px.merged_texts([p1, p2, p3], {"f.py": src})
    assert texts["f.py"].split("\n") == ["import x", "A", "b", "C", ""] and skipped == [("3", skipped[0][1])]
    assert "overlaps" in skipped[0][1]


@pytest.mark.skipif(not HAS_GIT, reason="needs git")
@pytest.mark.parametrize("folder", [DEMO, FIXTURES_JS, FIXTURES_JAVA], ids=["demo", "js", "java"])
def test_the_combined_diff_applies_with_git(folder, tmp_path):
    res = svc.scan_folder(str(folder))
    diff, skipped = px.combined_diff(res.patches, res.sources)
    assert diff and not skipped
    tree = tmp_path / "tree"
    shutil.copytree(folder, tree)
    (tmp_path / "m.patch").write_text(diff, encoding="utf-8", newline="\n")
    subprocess.run(["git", "init", "-q"], cwd=tree, check=True)
    for cmd in (["--check"], []):
        r = subprocess.run(["git", "apply", *cmd, str(tmp_path / "m.patch")], cwd=tree, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
    for rel in {p.file for p in res.patches if p.status == "generated" and p.file.endswith(".py")}:
        compile((tree / rel).read_text(encoding="utf-8"), rel, "exec")            # the patched Python still parses
    if js_check.node_available():
        for rel in {p.file for p in res.patches if p.status == "generated" and p.file.endswith(".js")}:
            assert subprocess.run(["node", "--check", str(tree / rel)]).returncode == 0
        for rel in (tree).glob("pqc_*.cjs"):
            assert subprocess.run(["node", "--check", str(rel)]).returncode == 0


def test_bundle_contents_and_deduplicated_helpers():
    res = svc.scan_folder(str(FIXTURES_JS))
    z = zipfile.ZipFile(io.BytesIO(px.bundle_zip(res.patches, res.sources)))
    names = z.namelist()
    assert {"README.txt", "migration.patch", "DEPENDENCIES.md", "NOTES.md"} <= set(names)
    assert names.count("new_files/pqc_hybrid.cjs") == 1 and names.count("new_files/pqc_sign.cjs") == 1   # once, not per patch
    assert sum(n.startswith("patches/") for n in names) == sum(p.status == "generated" for p in res.patches)
    assert any(n.startswith("patched_files/") for n in names)
    assert "npm install @noble/post-quantum@0.5.2" in z.read("DEPENDENCIES.md").decode()
    assert "no patch" in z.read("NOTES.md").decode()


def test_dependencies_are_grouped_by_ecosystem():
    ps = [fake_patch(status="generated", deps=["kyber-py>=1.0"]),
          fake_patch(status="generated", language="javascript", deps=["@noble/post-quantum@0.5.2"]),
          fake_patch(status="generated", language="java", deps=["org.bouncycastle:bcprov-jdk18on:1.80"],
                     modified_files={"pom.xml": "<x/>"}), fake_patch(status="unsupported", deps=["ignored"])]
    md = px.dependencies_md(ps)
    assert 'pip install "kyber-py>=1.0"' in md and "npm install @noble/post-quantum@0.5.2" in md
    assert "org.bouncycastle:bcprov-jdk18on:1.80" in md and "pom.xml" in md and "ignored" not in md
    assert "No extra dependencies" in px.dependencies_md([fake_patch(status="generated")])


def test_paths_in_a_bundle_cannot_leave_the_folder():
    p = fake_patch(status="generated", file="../../evil.py", edits=[[1, 1, "x"]], diff="d",
                   added_files={"../../../etc/new.py": "n", "/abs/h.py": "h"})
    names = zipfile.ZipFile(io.BytesIO(px.bundle_zip([p], {"../../evil.py": "a\n"}))).namelist()
    assert all(".." not in n.split("/") and not n.startswith("/") for n in names)
    assert "patched_files/evil.py" in names and "new_files/etc/new.py" in names and "new_files/abs/h.py" in names
    assert all(".." not in n.split("/") for n in zipfile.ZipFile(io.BytesIO(px.patch_zip(p))).namelist())


def test_single_patch_zip(demo):
    p = next(q for q in demo.patches if q.status == "generated" and q.file == "web/session.js")
    z = zipfile.ZipFile(io.BytesIO(px.patch_zip(p)))
    assert z.read("patch.diff").decode() == p.diff and "NOTES.md" in z.namelist()


# ---------------------------------------------------------------------------
# the Patches page
# ---------------------------------------------------------------------------
@pytest.fixture
def app():
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APPTEST_TIMEOUT).run()
    at.button(key="scan_demo").click().run()
    assert not at.exception
    at.switch_page(PATCHES_PAGE).run()
    assert not at.exception, at.exception
    return at


def metrics(at):
    return {m.label: int(m.value) for m in at.metric}


def test_patches_page_summary_and_table(app):
    assert metrics(app) == {"Findings": 9, "Patches ready": 2, "No automatic patch": 7, "Checked": 0}
    df = app.dataframe[0].value
    assert {"patch", "checked", "recommended replacement"} <= set(df.columns) and len(df) == 9
    assert sorted(df["patch"].str.startswith("diff ready")) == [False] * 7 + [True] * 2
    assert set(df[df["patch"].str.startswith("none:")]["checked"]) == {"No patch"}
    assert set(df[df["patch"] == "diff ready"]["checked"]) == {"Not verified"}
    sign = df[df["purpose"] == "sign"]
    assert len(sign) and not sign["recommended replacement"].str.contains("ML-KEM").any()


def test_verify_all_updates_the_badges(app):
    app.button(key="verify_all").click().run()
    assert not app.exception
    df = app.dataframe[0].value
    py = df[df["file"] == "auth/keys.py"]
    assert list(py[py["patch"] == "diff ready"]["checked"]) == ["Executed"]
    js = list(df[df["file"] == "web/session.js"][lambda d: d["patch"] == "diff ready"]["checked"])[0]
    expected = "Executed" if js_check.can_run_helpers() else "Syntax-verified" if js_check.node_available() \
        else "Not verified (a tool is missing)"
    assert js == expected
    assert metrics(app)["Checked"] == (2 if js_check.node_available() else 1)


def test_a_patch_shows_its_diff_before_after_files_and_downloads(app):
    app.selectbox(key="patch_pick").set_value(next(o for o in app.selectbox(key="patch_pick").options
                                                   if "web/session.js:7" in o)).run()
    assert not app.exception
    blocks = {c.language: c.value for c in app.code}
    assert "createHash('sha256')" in blocks["diff"] and blocks["diff"].startswith("--- a/web/session.js")
    assert any("sha1" in c.value for c in app.code if c.language == "javascript")           # before
    assert any("sha256" in c.value for c in app.code if c.language == "javascript")         # after
    assert {t.label for t in app.tabs} >= {"Diff", "Before / after", "New files", "Dependencies and notes",
                                           "What was checked"}
    assert {d.proto.label for d in app.get("download_button")} >= {
        "Download this patch (.diff)", "Download this patch with its files (.zip)", "All patches (.zip)",
        "migration.patch only"}
    assert any("Checked: Not verified" in w.value for w in app.warning)
    app.button(key="verify_one").click().run()
    assert not app.exception
    assert any("Checked: " in x.value for x in list(app.success) + list(app.warning))


def test_a_finding_without_a_patch_shows_why_and_the_recommendation(app):
    pick = next(o for o in app.selectbox(key="patch_pick").options if "TokenService.java:21" in o)
    app.selectbox(key="patch_pick").set_value(pick).run()
    assert not app.exception
    assert any("No automatic patch" in w.value and "factory method" in w.value for w in app.warning)
    assert any(s.value.startswith("Recommended:") for s in app.success) and not app.tabs


def test_a_page_without_stored_patches_still_shows_the_recommendations():
    from pqcweb import analysis
    at = AppTest.from_file(str(ROOT / "src" / "pqcweb" / "page_patches.py"), default_timeout=APPTEST_TIMEOUT)
    at.session_state["analysis"] = analysis.analyse(svc.scan_folder(str(DEMO)).findings)
    at.run()
    assert not at.exception and any("Scan the code again" in i.value for i in at.info)
    assert "patch" not in at.dataframe[0].value.columns and not [b for b in at.button if b.key == "verify_all"]


def test_github_scan_to_verified_patches_end_to_end(monkeypatch):
    """The Day 25 'done when': a repository URL, scanned, patched and checked in the app."""
    zbytes = make_zip({"r-abc/app.py": MD5_PY, "r-abc/lib/sig.py": "import hashlib\nh = hashlib.sha1(b'x').hexdigest()\n"})
    monkeypatch.setattr(svc, "fetch_github_zip", lambda text, limits=None, opener=None, progress=None, **k: (zbytes, "o/r"))
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APPTEST_TIMEOUT).run()
    next(t for t in at.text_input if t.key == "github_url").input("https://github.com/o/r").run()
    next(b for b in at.button if b.key == "scan_github").click().run()
    assert at.session_state["scan_label"] == "o/r"
    at.switch_page(PATCHES_PAGE).run()
    assert not at.exception and metrics(at)["Patches ready"] == 2
    at.button(key="verify_all").click().run()
    assert metrics(at)["Checked"] == 2
    bundle, migration = at.session_state["_bundle"]
    assert "sha256" in migration and "r-abc/app.py" in migration and zipfile.ZipFile(io.BytesIO(bundle)).testzip() is None


# ---------------------------------------------------------------------------
# the qubit calculator, linked to findings
# ---------------------------------------------------------------------------
def test_labels_and_qubits_for_findings(demo):
    from pqcweb import analysis, shor
    sizes = shor.finding_sizes(analysis.analyse(demo.findings)["mapped"])
    rsa = sizes["auth/keys.py:12  RSA 1024 bits"]
    assert rsa["primitive"] == "RSA" and rsa["bits"] == 1024 and not rsa["assumed"]
    assert shor.qubits_for("RSA", 1024) == shor.logical_qubits(1024) == 2051
    ecc = [v for k, v in sizes.items() if v["primitive"] == "ECC"]
    assert ecc and all(shor.qubits_for("ECC", v["bits"]) == risk.shor_qubits("ECC", v["bits"]) for v in ecc)
    assert any(k.endswith("(assumed)") for k in sizes)                              # an unknown size is marked
    assert all(shor.finding_label(m) is None for m in analysis.analyse(demo.findings)["mapped"]
               if m["canonical_primitive"] in ("AES", "SHA"))


def test_the_calculator_uses_the_ecc_estimate_for_an_ecc_finding(app):
    app.switch_page(SHOR_PAGE).run()
    app.radio(key="calc_source").set_value("A finding from the scan").run()
    ecc = next(o for o in app.selectbox(key="calc_finding").options if " ECC " in o)
    app.selectbox(key="calc_finding").set_value(ecc).run()
    assert not app.exception
    shown = {m.label: m.value for m in app.metric}
    assert shown["Key size"] == "256 bits" and shown["Logical qubits (9n + 2⌈log₂ n⌉ + 10)"] == "{:,}".format(
        risk.shor_qubits("ECC", 256))
    assert any("assumed" in w.value for w in app.warning)
    rsa = next(o for o in app.selectbox(key="calc_finding").options if "keys.py:12" in o)
    app.selectbox(key="calc_finding").set_value(rsa).run()
    shown = {m.label: m.value for m in app.metric}
    assert shown == {"Modulus": "1024 bits", "Logical qubits (2n + 3)": "2,051"} and not app.warning


def test_open_in_the_qubit_calculator_from_a_finding(app):
    app.switch_page(FINDINGS_PAGE).run()
    pick = next(o for o in app.selectbox(key="finding_pick").options if "keys.py:12" in o)
    app.selectbox(key="finding_pick").set_value(pick).run()
    app.button(key="to_calc").click().run()
    assert not app.exception
    assert app.session_state["calc_source"] == "A finding from the scan"
    assert app.session_state["calc_finding"] == "auth/keys.py:12  RSA 1024 bits"
    assert {m.label: m.value for m in app.metric} == {"Modulus": "1024 bits", "Logical qubits (2n + 3)": "2,051"}
    assert "calc_prefill" not in app.session_state                                    # used once
    # (AppTest keeps running the page it started the click on, so move explicitly: away and back again)
    app.switch_page(FINDINGS_PAGE).run()
    app.switch_page(SHOR_PAGE).run()
    assert {m.label: m.value for m in app.metric}["Modulus"] == "2048 bits"           # the default, not forced again


def test_symmetric_findings_have_no_calculator_button(app):
    app.switch_page(FINDINGS_PAGE).run()
    pick = next(o for o in app.selectbox(key="finding_pick").options if "AES" in o)
    app.selectbox(key="finding_pick").set_value(pick).run()
    assert not [b for b in app.button if b.key == "to_calc"]


# ---------------------------------------------------------------------------
# About
# ---------------------------------------------------------------------------
def test_about_page_describes_patches_honestly():
    at = AppTest.from_file(str(ROOT / "src" / "pqcweb" / "page_about.py"), default_timeout=APPTEST_TIMEOUT).run()
    text = " ".join(m.value for m in at.markdown)
    assert not at.exception and "not built yet" not in text
    for phrase in ("Executed", "Syntax-verified", "never applied to your repository", "run your tests", "3,309 bytes"):
        assert phrase in text
