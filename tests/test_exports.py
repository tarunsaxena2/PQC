"""Day 26: CSV, CBOM JSON, CycloneDX 1.6 and the PDF manager report."""
from tests import APPTEST_TIMEOUT  # noqa: E402
import csv
import io
import json
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "notebook"))
import cbom as cbom_mod  # noqa: E402
import exports as X  # noqa: E402
import risk  # noqa: E402
import scan_service as svc  # noqa: E402
from pqcweb import analysis as A  # noqa: E402
from tests.test_ingest_github import make_zip  # noqa: E402

try:
    import jsonschema
    import pypdf
    import reportlab  # noqa: F401
    from referencing import Registry, Resource
except ImportError as _exc:      # unittest (run_tests.py) and pytest both report this as a skip, not an error
    import unittest
    raise unittest.SkipTest("needs the export packages (%s): python -m pip install -r requirements.txt" % _exc)

SCHEMAS = ROOT / "schemas" / "cyclonedx"
FOLDERS = {"demo": ROOT / "demo" / "sample_repo", "js": ROOT / "tests" / "lang_fixtures" / "js",
           "java": ROOT / "tests" / "lang_fixtures" / "java", "python": ROOT / "tests" / "lang_fixtures" / "python"}


def validator():
    """The official CycloneDX 1.6 JSON schema (vendored, so this runs offline)."""
    load = lambda n: json.loads((SCHEMAS / n).read_text(encoding="utf-8"))            # noqa: E731
    registry = Registry().with_resources([("http://cyclonedx.org/schema/" + n, Resource.from_contents(load(n)))
                                          for n in ("spdx.schema.json", "jsf-0.82.schema.json")])
    return jsonschema.Draft7Validator(load("bom-1.6.schema.json"), registry=registry)


@pytest.fixture(scope="module")
def analyses():
    return {name: A.analyse(svc.scan_folder(str(path)).findings) for name, path in FOLDERS.items() if path.exists()}


@pytest.fixture(scope="module")
def demo(analyses):
    return analyses["demo"]


def pdf_pages(data):
    reader = pypdf.PdfReader(io.BytesIO(data))
    return [p.extract_text() for p in reader.pages]


def pdf_text(data):
    return "\n".join(pdf_pages(data))


def rows(text):
    return list(csv.DictReader(io.StringIO(text)))


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------
def test_findings_csv_is_ranked_and_complete(demo):
    out = rows(X.findings_csv(demo["mapped"]))
    assert len(out) == 9 and list(out[0]) == list(X.FINDING_COLUMNS)
    assert [int(r["rank"]) for r in out] == list(range(1, 10))
    scores = [float(r["risk_score"]) for r in out]
    assert scores == sorted(scores, reverse=True) and scores[0] == 74.6
    top = out[0]
    assert (top["file"], top["line"], top["primitive"], top["risk_band"], top["key_size"]) == \
        ("auth/keys.py", "12", "RSA", "High", "1024")
    assert {r["phase"] for r in out} <= {"Fix now", "0-6 months", "6-12 months", "Later"}
    assert all(r["recommendation"] for r in out)
    sign = [r for r in out if r["usage_purpose"] == "sign"]
    assert sign and not any("ML-KEM" in r["recommendation"] for r in sign)


def test_csv_lines_end_in_crlf_and_the_download_has_a_bom(demo):
    text = X.findings_csv(demo["mapped"])
    assert text.count("\r\n") == 10 and "\n" not in text.replace("\r\n", "")
    assert X.as_download(text)[:3] == b"\xef\xbb\xbf" and X.as_download(text).decode("utf-8-sig") == text


@pytest.mark.parametrize("value,expected", [
    ("=1+1", "'=1+1"), ("+cmd|' /C calc'!A0", "'+cmd|' /C calc'!A0"), ("-2+3", "'-2+3"), ("@SUM(A1)", "'@SUM(A1)"),
    ("\t=x", "'\t=x"), ("\r=x", "'\r=x"), (" =1+1", "' =1+1"), ("=HYPERLINK(\"http://x\")", "'=HYPERLINK(\"http://x\")"),
    ("plain", "plain"), ("a=b", "a=b"), ("", ""), (None, ""), (5, "5"), (-5, "-5"), (74.6, "74.6"), ("-5", "-5"),
    ("3.5", "3.5"), (True, "True"),
])
def test_csv_cells_cannot_run_as_formulas(value, expected):
    assert X.csv_safe(value) == expected


def test_a_hostile_repository_cannot_put_a_formula_into_the_csv(tmp_path):
    # (the name only uses characters Windows allows in a file name: no | < > " : ? *)
    (tmp_path / "=cmd' C calc'!A0.py").write_text("import hashlib\nh = hashlib.md5(b'x').hexdigest()  # =evil\n", encoding="utf-8")
    (tmp_path / "@SUM(A1).py").write_text("import hashlib\nh = hashlib.md5(b'x').hexdigest()\n", encoding="utf-8")
    a = A.analyse(svc.scan_folder(str(tmp_path)).findings)
    out = rows(X.findings_csv(a["mapped"]))
    assert {r["file"] for r in out} == {"'=cmd' C calc'!A0.py", "'@SUM(A1).py"}
    assert out and all(not v.startswith(("=", "+", "@")) for r in out for v in r.values())


def test_csv_quotes_commas_quotes_and_newlines():
    text = X.rows_csv([{"a": 'he said "hi", ok', "b": "line1\nline2", "c": "é ü 漢"}], ["a", "b", "c"])
    back = list(csv.reader(io.StringIO(text)))
    assert back == [["a", "b", "c"], ['he said "hi", ok', "line1\nline2", "é ü 漢"]]


def test_cbom_csv_has_one_row_per_entry(demo):
    out = rows(X.cbom_csv(demo["cbom"]))
    assert len(out) == demo["cbom"]["entry_count"] == 7 and list(out[0]) == list(X.CBOM_COLUMNS)
    first = out[0]
    assert first["id"] == "CBOM-001" and first["primitive"] == "RSA" and "auth/keys.py:5; service/TokenService.java:21" in first["locations"]
    assert first["location_count"] == "2" and float(first["risk_score"]) == 64.3 and first["risk_band"] == "High"
    assert [r["id"] for r in out] == [e["id"] for e in demo["cbom"]["entries"]]


def test_the_filtered_view_exports_with_nan_as_empty():
    import pandas as pd
    df = pd.DataFrame({"file": ["a.py", "=b"], "key_size": [2048.0, float("nan")]})
    text = X.rows_csv(df.astype(object).where(df.notna(), None).to_dict("records"), list(df.columns))
    assert list(csv.reader(io.StringIO(text))) == [["file", "key_size"], ["a.py", "2048.0"], ["'=b", ""]]


# ---------------------------------------------------------------------------
# CBOM JSON
# ---------------------------------------------------------------------------
def test_cbom_json_round_trips_and_follows_the_project_schema(analyses):
    for name, a in analyses.items():
        text = X.cbom_json(a["cbom"])
        assert json.loads(text) == a["cbom"], name
        assert cbom_mod.validate_cbom(json.loads(text)) == [], name


# ---------------------------------------------------------------------------
# CycloneDX 1.6
# ---------------------------------------------------------------------------
def test_cyclonedx_is_valid_against_the_official_schema(analyses):
    v = validator()
    for name, a in analyses.items():
        bom = X.cyclonedx(a, label=name, timestamp="2026-10-21T07:30:00Z")
        errors = sorted(v.iter_errors(bom), key=lambda e: list(e.path))
        assert not errors, (name, [(list(e.path), e.message[:100]) for e in errors[:3]])
        assert len(bom["components"]) >= a["cbom"]["entry_count"]
        refs = [c["bom-ref"] for c in bom["components"]]
        assert len(set(refs)) == len(refs)
        covered = {(o["location"], o.get("line")) for c in bom["components"] for o in c["evidence"]["occurrences"]}
        wanted = {tuple([f.rpartition(":")[0], int(f.rpartition(":")[2])]) for e in a["cbom"]["entries"] for f in e["files"]}
        assert covered == wanted, name                       # every place in the CBOM is evidence of some asset


def test_the_validator_is_real_it_rejects_a_broken_bom(demo):
    v = validator()
    bom = X.cyclonedx(demo)
    assert not list(v.iter_errors(bom))
    bad = json.loads(json.dumps(bom))
    del bad["components"][0]["name"]
    bad["components"][1]["cryptoProperties"]["algorithmProperties"]["primitive"] = "not-a-primitive"
    bad["specVersion"] = 1.6
    assert len(list(v.iter_errors(bad))) >= 3


def test_cyclonedx_content(demo):
    bom = X.cyclonedx(demo, label="demo")
    assert (bom["bomFormat"], bom["specVersion"], bom["version"]) == ("CycloneDX", "1.6", 1)
    assert bom["metadata"]["component"]["name"] == "demo" and "timestamp" not in bom["metadata"]
    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(set(refs)) == len(refs) and refs[0] == "crypto-asset/CBOM-001" and len(refs) == 8
    assert bom["dependencies"] == [{"ref": "application", "dependsOn": refs}]
    assert all(c["type"] == "cryptographic-asset" and c["cryptoProperties"]["assetType"] == "algorithm"
               for c in bom["components"])
    by_name = {c["name"]: c for c in bom["components"]}
    rsa = next(c for c in bom["components"] if c["name"] == "RSA-1024")
    algo = rsa["cryptoProperties"]["algorithmProperties"]
    assert algo["primitive"] == "pke"                      # only a key generation is visible: RSA as an algorithm
    assert algo["parameterSetIdentifier"] == "1024" and algo["classicalSecurityLevel"] == 80
    assert algo["nistQuantumSecurityLevel"] == 0 and rsa["cryptoProperties"]["oid"] == "1.2.840.113549.1.1.1"
    assert rsa["evidence"]["occurrences"] == [{"location": "auth/keys.py", "line": 12}]
    props = {p["name"]: p["value"] for p in rsa["properties"]}
    assert props["pqc-advisor:risk-score"] == "74.6" and props["pqc-advisor:risk-band"] == "High"
    assert "ML-KEM" in props["pqc-advisor:recommended-pqc"]
    assert {"MD5", "SHA-1"} <= set(by_name)                  # one CBOM entry, two algorithms: two assets
    assert by_name["MD5"]["bom-ref"] != by_name["SHA-1"]["bom-ref"] and by_name["MD5"]["bom-ref"].startswith("crypto-asset/CBOM-")
    assert by_name["MD5"]["cryptoProperties"]["algorithmProperties"]["primitive"] == "hash"
    assert by_name["MD5"]["cryptoProperties"]["oid"] == "1.2.840.113549.2.5"
    assert by_name["SHA-1"]["cryptoProperties"]["oid"] == "1.3.14.3.2.26"
    assert by_name["SHA-1"]["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"] == ["digest"]
    assert by_name["MD5"]["evidence"]["occurrences"] == [{"location": "auth/keys.py", "line": 16}]
    assert by_name["SHA-1"]["evidence"]["occurrences"] == [{"location": "web/session.js", "line": 7}]
    assert by_name["MD5"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0


def test_cyclonedx_maps_primitives_modes_curves_and_padding(analyses):
    comps = X.cyclonedx(analyses["js"])["components"]
    algo = lambda c: c["cryptoProperties"]["algorithmProperties"]                      # noqa: E731
    aes = [c for c in comps if c["name"].startswith("AES")]
    assert aes and all(algo(c)["primitive"] == "block-cipher" and "mode" in algo(c) for c in aes)
    assert any(c["name"] in ("AES-256-CBC", "AES-128-ECB", "AES-128-CBC", "AES-256-ECB") for c in aes)
    assert any(algo(c)["mode"] == "ecb" for c in aes) or any(algo(c)["mode"] == "cbc" for c in aes)
    assert any(algo(c).get("nistQuantumSecurityLevel") == 5 for c in aes if c["name"].startswith("AES-256"))
    ecc = [c for c in comps if c["name"].startswith("ECC")]
    assert ecc and any(algo(c).get("curve") for c in ecc)
    assert any(c["name"].startswith("ECC-256 (") and algo(c)["curve"] in c["name"] for c in ecc)
    assert any(algo(c)["primitive"] == "key-agree" for c in comps)
    assert any(algo(c).get("padding") == "pkcs1v15" for c in comps)
    assert not any(algo(c)["cryptoFunctions"] != ["unknown"] and "unknown" in algo(c)["cryptoFunctions"] for c in comps)
    sign = X.cyclonedx(analyses["python"])["components"]
    assert any(algo(c)["primitive"] == "signature" for c in sign + comps)


def test_cyclonedx_is_deterministic_and_the_timestamp_is_optional(demo):
    a, b = X.cyclonedx_json(demo, "x"), X.cyclonedx_json(demo, "x")
    assert a == b and json.loads(a)["serialNumber"].startswith("urn:uuid:")
    assert X.cyclonedx(demo, "x")["serialNumber"] != X.cyclonedx(demo, "y")["serialNumber"]
    assert X.cyclonedx(demo, "x", timestamp="2026-01-01T00:00:00Z")["metadata"]["timestamp"] == "2026-01-01T00:00:00Z"


def test_cyclonedx_records_the_assumptions_and_follows_the_sliders(demo):
    p = risk.RiskParams(sensitivity=0.9, shelf_life_years=40, exposure=0.95)
    a = A.rescore(demo, p)
    bom = X.cyclonedx(a, "x", p)
    props = {x["name"]: x["value"] for x in bom["metadata"]["properties"]}
    assert float(props["pqc-advisor:shelf-life-years"]) == 40 and props["pqc-advisor:exposure"] == "0.95"
    scores = {c["name"]: next(q["value"] for q in c["properties"] if q["name"] == "pqc-advisor:risk-score")
              for c in bom["components"]}
    assert scores != {c["name"]: next(q["value"] for q in c["properties"] if q["name"] == "pqc-advisor:risk-score")
                      for c in X.cyclonedx(demo, "x")["components"]}
    assert not list(validator().iter_errors(bom))


def test_cyclonedx_for_an_empty_scan_and_hostile_names(tmp_path):
    empty = A.analyse([])
    bom = X.cyclonedx(empty, "nothing")
    assert bom["components"] == [] and not list(validator().iter_errors(bom))
    (tmp_path / "evil.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    a = A.analyse(svc.scan_folder(str(tmp_path)).findings)
    hostile = '<script>"quote\'.py'                  # not a legal file name on Windows, so it is put in by hand
    for m in a["mapped"]:
        m["file"] = hostile
    for e in a["cbom"]["entries"]:
        e["files"] = [f.replace("evil.py", hostile) for f in e["files"]]
    bom = X.cyclonedx(a, '<img src="x">')
    assert not list(validator().iter_errors(bom)) and "<script>" in json.dumps(bom)    # data only, never interpreted
    assert bom["components"][0]["evidence"]["occurrences"][0]["location"] == hostile


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------
def test_pdf_is_a_real_pdf_with_metadata(demo):
    data = X.report_pdf(demo, label="demo repo", generated="2026-10-21")
    assert data[:5] == b"%PDF-" and data.rstrip().endswith(b"%%EOF")
    reader = pypdf.PdfReader(io.BytesIO(data))
    assert 1 <= len(reader.pages) <= 4
    assert reader.metadata.title == "Post-quantum migration report: demo repo" and reader.metadata.author == "PQC Migration Advisor"


def test_pdf_has_the_expected_sections_and_rows(demo):
    """The Day 26 'done when': the rows of the ranking are in the PDF text."""
    text = pdf_text(X.report_pdf(demo, label="demo repo", generated="2026-10-21"))
    for heading in ("Post-quantum migration report", "1. Summary", "2. The 10 highest risks", "3. Roadmap by phase",
                    "4. Assumptions behind the scores", "5. Limitations"):
        assert heading in text
    assert "demo repo" in text and "2026-10-21" in text
    assert "The scan found 9 uses of cryptography in 3 file(s). 4 of them are rated Critical or High." in text
    top = X.ranked(demo["mapped"])[:10]
    lines = text.split("\n")
    position = -1
    for i, m in enumerate(top, 1):
        where = "%s:%s" % (m["file"], m["line"])
        assert where in lines, where
        at = lines.index(where, position + 1)                    # in rank order
        assert lines[at - 3] == str(i) and lines[at - 2] == str(m["risk_score"]) and lines[at - 1] == m["risk_band"]
        position = at
    for name in ("Fix now", "0-6 months", "6-12 months", "Later"):
        assert name in text
    assert "Phase 0: Fix now (4 findings)" in text and "Phase 3: Later" in text
    assert "ML-DSA-65 (FIPS 204)" in text and "Harvest now, decrypt later" in text


def test_pdf_shows_all_ten_ranks_including_10(analyses):
    """Rank 10 once broke into '1' and '0' because the first column was too narrow."""
    a = analyses["js"]
    text = pdf_text(X.report_pdf(a))
    lines = text.split("\n")
    top = X.ranked(a["mapped"])[:10]
    assert len(top) == 10
    position = -1
    for i, m in enumerate(top, 1):
        where = "%s:%s" % (m["file"], m["line"])
        at = lines.index(where, position + 1)
        assert lines[at - 3] == str(i) and lines[at - 2] == str(m["risk_score"]) and lines[at - 1] == m["risk_band"], (i, where)
        position = at


def test_pdf_lists_assumptions_and_limitations(demo):
    p = risk.RiskParams(sensitivity=0.8, shelf_life_years=40, migration_years=5, years_to_crqc=12, exposure=0.5)
    text = pdf_text(X.report_pdf(A.rescore(demo, p), params=p))
    assert "Data sensitivity 0.8" in text and "shelf life 40 years" in text and "Migration time 5 years" in text
    assert "years until a quantum computer" in text.replace("\n", " ") and "12 (an assumption)" in text.replace("\n", " ")
    assert "0.5 (stated)" in text.replace("\n", " ")
    flat = " ".join(text.split())
    for limit in X.LIMITATIONS:
        assert limit[:60] in flat
    assert "X + Y" not in text and "more than the 12 years" in flat          # 40 + 5 years is longer than 12


def test_pdf_changes_with_the_assumptions(demo):
    other = risk.RiskParams(shelf_life_years=40)
    a, b = pdf_text(X.report_pdf(demo)), pdf_text(X.report_pdf(A.rescore(demo, other), params=other))
    assert a != b and "TokenService.java:21" in a and "TokenService.java:21" in b


def test_pdf_with_nothing_found_and_with_many_findings(tmp_path):
    empty = pdf_text(X.report_pdf(A.analyse([]), label="empty"))
    assert "No cryptography was found" in empty and "Nothing to rank." in empty and "5. Limitations" in empty
    (tmp_path / "many.py").write_text("import hashlib\n" + "h = hashlib.md5(b'x')\n" * 120, encoding="utf-8")
    a = A.analyse(svc.scan_folder(str(tmp_path)).findings)
    pages = pdf_pages(X.report_pdf(a))
    full = "\n".join(pages)
    assert "120 uses of cryptography" in full and full.count("many.py:") == 10 + 5       # top 10, then 5 listed in phase 0
    assert "... and 115 more in this phase" in " ".join(full.split())


def test_pdf_text_from_a_hostile_repository_is_shown_not_interpreted(tmp_path, monkeypatch):
    from PIL import Image
    Image.new("RGB", (40, 40), (255, 0, 0)).save(tmp_path / "s.png")
    monkeypatch.chdir(tmp_path)                                   # reportlab would find s.png from here
    img = '<img src="s.png" width="300" height="300"/>'
    (tmp_path / "evil.py").write_text("import hashlib\nh = hashlib.md5(b'x').hexdigest()\n", encoding="utf-8")
    a = A.analyse(svc.scan_folder(str(tmp_path)).findings)
    a["mapped"][0]["recommendation"] = img + " <para><u>use</u></para> SHA-256 & \u2192 \u2265 \u6f22\u5b57 \x00\x07 end"
    a["mapped"][0]["file"] = img + '<font color="red">x</font>/<b>bold</b> & more.py'
    plain = X.report_pdf(A.analyse([]), label="x")
    assert b"/Subtype /Image" not in plain
    data = X.report_pdf(a, label=img + "<b>label</b>")
    assert b"/Subtype /Image" not in data                         # the picture named in the text was not loaded
    flat = " ".join(pdf_text(data).split())
    assert '<font color="red">x</font>/<b>bold</b> & more.py' in flat       # the file name is shown as written
    assert img + " <para><u>use</u></para> SHA-256 & -> >= ?? end" in flat
    assert img + "<b>label</b>" in flat


def test_pdf_text_helper():
    assert X._pdf_text("a \u2265 b \u2192 c \u2014 d \u2022 e \u6f22") == "a >= b -> c \u2014 d \u2022 e ?"
    assert X._pdf_text("x" * 20, 10) == "xxxxxxx..." and X._pdf_text(None) == ""
    assert X._clip_left("a/" * 40, 20) == "..." + ("a/" * 40)[-17:]


# ---------------------------------------------------------------------------
# the website
# ---------------------------------------------------------------------------
def test_exports_through_the_app():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APPTEST_TIMEOUT).run()
    at.button(key="scan_demo").click().run()
    at.switch_page("src/pqcweb/page_cbom.py").run()
    assert not at.exception, at.exception
    labels = {b.key: b.proto.label for b in at.get("download_button")}
    assert labels == {"dl_findings_csv": "Ranked findings (CSV)", "dl_cbom_csv": "CBOM as CSV",
                      "dl_report_pdf": "Manager report (PDF)", "dl_cbom_json": "CBOM as JSON",
                      "dl_cbom_cdx": "CycloneDX 1.6 (JSON)", "dl_cbom_md": "CBOM as Markdown"}
    key, files = at.session_state["_exports"]
    assert set(files) == {"findings.csv", "cbom.csv", "cbom.json", "cbom.cdx.json", "cbom.md", "report.pdf"}
    assert all(files.values())
    assert files["report.pdf"][:5] == b"%PDF-" and not list(validator().iter_errors(json.loads(files["cbom.cdx.json"])))
    assert json.loads(files["cbom.cdx.json"])["metadata"]["component"]["name"] == "demo repo"
    assert len(rows(files["findings.csv"].decode("utf-8-sig"))) == 9
    assert "74.6" in pdf_text(files["report.pdf"])
    # the files follow the sliders: a new analysis means new files
    at.switch_page("src/pqcweb/page_findings.py").run()
    at.sidebar.slider(key="risk_shelf_life").set_value(40).run()
    at.switch_page("src/pqcweb/page_cbom.py").run()
    key2, files2 = at.session_state["_exports"]
    assert key2 != key and files2["findings.csv"] != files["findings.csv"]
    assert '"pqc-advisor:shelf-life-years",\n        "value": "40.0"' in files2["cbom.cdx.json"].decode() and "shelf life 40 years" in " ".join(pdf_text(files2["report.pdf"]).split())


def test_the_roadmap_and_findings_pages_offer_their_downloads():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APPTEST_TIMEOUT).run()
    at.button(key="scan_demo").click().run()
    at.switch_page("src/pqcweb/page_roadmap.py").run()
    assert not at.exception and [b.key for b in at.get("download_button")] == ["dl_report_pdf_roadmap"]
    at.switch_page("src/pqcweb/page_findings.py").run()
    assert not at.exception and [b.key for b in at.get("download_button")] == ["dl_view_csv"]


def test_one_failing_export_does_not_break_the_page(monkeypatch):
    from streamlit.testing.v1 import AppTest
    monkeypatch.setattr(X, "report_pdf", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("no pdf")))
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APPTEST_TIMEOUT).run()
    at.button(key="scan_demo").click().run()
    at.switch_page("src/pqcweb/page_cbom.py").run()
    assert not at.exception
    assert "dl_report_pdf" not in {b.key for b in at.get("download_button")} and len(at.get("download_button")) == 5
    assert any("Manager report (PDF): could not be built" in c.value and "RuntimeError: no pdf" in c.value for c in at.caption)


def test_a_missing_package_is_named_on_the_page(monkeypatch):
    """What a person sees when reportlab is not installed: which package, and what to run."""
    import builtins
    from streamlit.testing.v1 import AppTest
    real_import = builtins.__import__

    def no_reportlab(name, *a, **k):
        if name.startswith("reportlab"):
            raise ModuleNotFoundError("No module named 'reportlab'", name="reportlab")
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", no_reportlab)
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APPTEST_TIMEOUT).run()
    at.button(key="scan_demo").click().run()
    at.switch_page("src/pqcweb/page_cbom.py").run()
    assert not at.exception
    assert any("Manager report (PDF): could not be built" in c.value and "'reportlab' is not installed" in c.value
               and "pip install -r requirements.txt" in c.value for c in at.caption)
    assert len(at.get("download_button")) == 5
