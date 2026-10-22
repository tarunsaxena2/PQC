"""Every website page runs headless, with and without a scan."""
from tests import APPTEST_TIMEOUT  # noqa: E402
import sys
from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "notebook"))
import scanner  # noqa: E402
from pqcweb import analysis  # noqa: E402

PAGES = ROOT / "src" / "pqcweb"
NEEDS_SCAN = ["page_findings.py", "page_cbom.py", "page_roadmap.py", "page_patches.py"]
ALL_PAGES = NEEDS_SCAN + ["page_scan.py", "page_shor.py", "page_about.py"]


@pytest.fixture(scope="module")
def demo():
    findings = scanner.scan_path(str(ROOT / "demo" / "sample_repo"))
    return analysis.analyse(findings)


def page(name, demo=None):
    at = AppTest.from_file(str(PAGES / name), default_timeout=APPTEST_TIMEOUT)
    if demo is not None:
        at.session_state["analysis"] = demo
    return at.run()


@pytest.mark.parametrize("name", ALL_PAGES)
def test_every_page_runs_with_a_scan(name, demo):
    at = page(name, demo)
    assert not at.exception, at.exception


@pytest.mark.parametrize("name", NEEDS_SCAN)
def test_pages_ask_for_a_scan_first(name):
    at = page(name)
    assert not at.exception
    assert any("No scan yet" in i.value for i in at.info)


@pytest.mark.parametrize("name", ["page_about.py", "page_shor.py", "page_scan.py"])
def test_independent_pages_work_without_a_scan(name):
    assert not page(name).exception


def test_findings_filter_and_detail(demo):
    at = page("page_findings.py", demo)
    assert len(at.dataframe[0].value) == 9
    at.multiselect[0].set_value(["java"]).run()          # Language filter
    assert len(at.dataframe[0].value) == 3
    assert any("Recommended" in s.value for s in at.success)
    assert any("PKCS" in w.value for w in at.warning) or at.selectbox[0].value


def test_findings_search_with_no_match(demo):
    at = page("page_findings.py", demo)
    at.text_input(key="findings_search").set_value("zzz-not-there").run()
    assert not at.exception and any("No finding matches" in i.value for i in at.info)


def test_cbom_page_shows_entries_and_downloads(demo):
    pytest.importorskip("reportlab")          # the PDF button needs it (tests/test_environment.py says what is missing)
    at = page("page_cbom.py", demo)
    assert len(at.dataframe[0].value) == demo["cbom"]["entry_count"]
    assert {b.proto.label for b in at.get("download_button")} == {
        "Ranked findings (CSV)", "CBOM as CSV", "Manager report (PDF)", "CBOM as JSON", "CycloneDX 1.6 (JSON)",
        "CBOM as Markdown"}


def test_roadmap_counts_add_up(demo):
    at = page("page_roadmap.py", demo)
    cards = [m.value for m in at.markdown if 'class="pqc-card' in m.value]
    assert len(cards) == 4
    total = sum(int(c.split("<b>")[1].split("</b>")[0]) for c in cards)
    assert total == 9


def test_patches_page_lists_recommendations(demo):
    at = page("page_patches.py", demo)
    df = at.dataframe[0].value
    assert len(df) == 9 and "recommended replacement" in df.columns
    sign_rows = df[df["purpose"] == "sign"]
    assert len(sign_rows) and not sign_rows["recommended replacement"].str.contains("ML-KEM").any()


def test_qubit_calculator_default_and_change(demo):
    at = page("page_shor.py", demo)
    assert any(m.value == "4,099" for m in at.metric)
    at.number_input(key="calc_bits").set_value(1024).run()
    assert any(m.value == "2,051" for m in at.metric)


def test_qubit_calculator_uses_a_scanned_size(demo):
    at = page("page_shor.py", demo)
    at.radio(key="calc_source").set_value("A finding from the scan").run()
    assert not at.exception and at.selectbox(key="calc_finding").value


def test_shor_live_run_button():
    pytest.importorskip("qiskit_aer")
    at = page("page_shor.py")
    at.slider(key="shor_shots").set_value(64)
    at.button(key="shor_run").click().run()
    assert not at.exception
    assert any(m.label == "Success rate" for m in at.metric)


def test_scan_page_feeds_the_other_pages():
    at = page("page_scan.py")
    at.button(key="scan_demo").click().run()
    assert at.session_state["analysis"]["mapped"] and not at.exception


def test_full_site_navigation_entry():
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APPTEST_TIMEOUT).run()
    assert not at.exception
    at.button(key="scan_demo").click().run()
    assert not at.exception and len(at.dataframe) == 1


def test_pages_cope_with_an_unrecognised_finding():
    a = analysis.analyse([{"file": "x.java", "line": 1}])
    for name in NEEDS_SCAN:
        at = page(name, a)
        assert not at.exception, (name, at.exception)
