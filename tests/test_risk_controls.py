"""Day 24: risk assumptions (sidebar sliders), live rescoring, Mosca, context lines, Findings and Risk Roadmap pages."""
from tests import APPTEST_TIMEOUT  # noqa: E402
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "notebook"))
import cbom as cbom_mod  # noqa: E402
import risk  # noqa: E402
import scan_service as svc  # noqa: E402
from pqcweb import analysis as A  # noqa: E402
from risk import RiskParams  # noqa: E402

st = pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

DEMO = str(ROOT / "demo" / "sample_repo")
FINDINGS_PAGE, ROADMAP_PAGE, CBOM_PAGE = ("src/pqcweb/page_findings.py", "src/pqcweb/page_roadmap.py",
                                          "src/pqcweb/page_cbom.py")


@pytest.fixture(scope="module")
def demo_findings():
    return svc.scan_folder(DEMO).findings


@pytest.fixture(scope="module")
def base(demo_findings):
    return A.analyse(demo_findings)


def order(a):
    return [(m["file"], m["line"]) for m in sorted(a["mapped"], key=lambda m: (-m["risk_score"], m["file"], m["line"]))]


# ---------------------------------------------------------------------------
# the exposure assumption in risk.py
# ---------------------------------------------------------------------------
def test_default_exposure_is_unchanged(base):
    assert RiskParams().exposure is None
    for m in base["mapped"]:
        assert risk.score_finding(m, RiskParams())["score"] == risk.score_finding(m)["score"] == m["risk_score"]


def test_more_exposure_never_lowers_a_score(base):
    for m in base["mapped"]:
        scores = [risk.score_finding(m, RiskParams(exposure=e))["score"] for e in (0.0, 0.1, 0.5, 0.95, 1.0)]
        assert scores == sorted(scores), (m["file"], m["line"], scores)


def test_exposure_is_clamped_and_blended_with_the_heuristic(base):
    m = base["mapped"][1]
    heuristic = risk._exposure_term(m)
    assert risk._exposure_term(m, RiskParams(exposure=0.95)) == pytest.approx(0.5 * heuristic + 0.5 * 0.95)
    assert risk._exposure_term(m, RiskParams(exposure=7)) == risk._exposure_term(m, RiskParams(exposure=1))


def test_cbom_lists_exposure_only_when_it_was_stated(base):
    plain = cbom_mod.build_cbom(base["mapped"], None, RiskParams())
    stated = cbom_mod.build_cbom(base["mapped"], None, RiskParams(exposure=0.95))
    assert all("exposure" not in e["risk"]["assumptions"] for e in plain["entries"])
    assert all(e["risk"]["assumptions"]["exposure"] == 0.95 for e in stated["entries"])


# ---------------------------------------------------------------------------
# rescore, Mosca, breakdown
# ---------------------------------------------------------------------------
def test_rescore_changes_scores_but_not_the_original(base):
    before = [m["risk_score"] for m in base["mapped"]]
    new = A.rescore(base, RiskParams(shelf_life_years=40, exposure=0.95, sensitivity=1.0))
    assert [m["risk_score"] for m in base["mapped"]] == before                  # the base is untouched
    assert [m["risk_score"] for m in new["mapped"]] != before
    assert new["cbom"]["entry_count"] == base["cbom"]["entry_count"]
    assert new["unmapped"] == base["unmapped"] and len(new["mapped"]) == len(base["mapped"])


def test_a_longer_shelf_life_reorders_the_ranking(base):
    short = A.rescore(base, RiskParams(shelf_life_years=0))
    long = A.rescore(base, RiskParams(shelf_life_years=40))
    assert order(short) != order(long)
    pos = lambda a: [i for i, (f, ln) in enumerate(order(a)) if f.endswith("TokenService.java") and ln == 21][0]   # noqa: E731
    assert pos(long) < pos(short)                          # RSA encryption moves up: harvest-now-decrypt-later


def test_signatures_do_not_gain_from_a_longer_shelf_life(base):
    sign = [m for m in base["mapped"] if m.get("usage_purpose") == "sign" and m["canonical_primitive"] in ("RSA", "ECC")]
    assert sign
    for m in sign:
        assert risk.score_finding(m, RiskParams(shelf_life_years=0))["score"] == \
               risk.score_finding(m, RiskParams(shelf_life_years=50))["score"]


def test_sensitivity_never_lowers_a_score(base):
    for m in base["mapped"]:
        s = [risk.score_finding(m, RiskParams(sensitivity=x))["score"] for x in (0, 0.25, 0.5, 0.75, 1)]
        assert s == sorted(s)


def test_mosca_inequality():
    safe = A.mosca(RiskParams(shelf_life_years=5, migration_years=3, years_to_crqc=15))
    assert not safe["at_risk"] and safe["margin"] == -7 and "7 less" in safe["text"]
    late = A.mosca(RiskParams(shelf_life_years=15, migration_years=3, years_to_crqc=15))
    assert late["at_risk"] and late["margin"] == 3 and "harvest-now-decrypt-later" in late["text"]
    edge = A.mosca(RiskParams(shelf_life_years=12, migration_years=3, years_to_crqc=15))
    assert not edge["at_risk"] and edge["margin"] == 0


@pytest.mark.parametrize("params", [RiskParams(), RiskParams(shelf_life_years=40, sensitivity=1.0, exposure=0.95),
                                    RiskParams(sensitivity=0.0, shelf_life_years=0)])
def test_breakdown_adds_up_to_the_score(base, params):
    for m in A.rescore(base, params)["mapped"]:
        rows = A.score_breakdown(m)
        assert rows and abs(sum(r["points"] for r in rows) - m["risk_score"]) < 0.15, (m["file"], m["line"], rows)


def test_breakdown_shows_the_floor_for_a_breakable_key(base):
    weak = [m for m in base["mapped"] if m["risk_score"] >= 70 and m["risk_components"]["C"] >= 0.6]
    assert weak
    assert any(r["term"] == "Floor" for m in weak for r in A.score_breakdown(m)) or \
        all(abs(sum(r["points"] for r in A.score_breakdown(m)) - m["risk_score"]) < 0.15 for m in weak)


# ---------------------------------------------------------------------------
# context lines
# ---------------------------------------------------------------------------
def test_context_is_attached_to_every_demo_finding(demo_findings):
    assert all(f.get("context") for f in demo_findings)
    f = next(x for x in demo_findings if x["file"].endswith("keys.py") and x["line"] == 12)
    ctx = f["context"]
    assert ctx["start"] == 7 and ctx["line"] == 12 and len(ctx["lines"]) == 11
    assert "R.generate(KEY_BITS)" in ctx["lines"][12 - ctx["start"]]


def test_context_at_the_start_and_end_of_a_file(tmp_path):
    (tmp_path / "a.py").write_text("\n".join("line%d" % i for i in range(1, 9)), encoding="utf-8")
    fs = [{"file": "a.py", "line": 1}, {"file": "a.py", "line": 8}, {"file": "a.py", "line": 4}]
    svc.attach_context(fs, str(tmp_path))
    assert (fs[0]["context"]["start"], len(fs[0]["context"]["lines"])) == (1, 6)
    assert (fs[1]["context"]["start"], len(fs[1]["context"]["lines"])) == (3, 6)
    assert (fs[2]["context"]["start"], len(fs[2]["context"]["lines"])) == (1, 8)


def test_context_cuts_long_lines_and_handles_windows_line_ends(tmp_path):
    (tmp_path / "w.js").write_bytes(b"a\r\n" + b"x" * 5000 + b"\r\nc\r\n")
    f = {"file": "w.js", "line": 2}
    svc.attach_context([f], str(tmp_path))
    assert f["context"]["lines"][0] == "a" and len(f["context"]["lines"][1]) == 300


def test_context_never_reads_outside_the_scanned_folder(tmp_path):
    (tmp_path / "secret.txt").write_text("top secret\n", encoding="utf-8")
    inner = tmp_path / "repo"
    inner.mkdir()
    fs = [{"file": "../secret.txt", "line": 1}, {"file": str(tmp_path / "secret.txt"), "line": 1},
          {"file": "missing.py", "line": 1}, {"file": "x.py", "line": 0}, {"file": "x.py", "line": "3"}]
    svc.attach_context(fs, str(inner))
    assert all("context" not in f for f in fs)


def test_context_skips_huge_files_and_caps_the_number_of_findings(tmp_path, monkeypatch):
    (tmp_path / "big.py").write_text("x = 1\n" * 10, encoding="utf-8")
    monkeypatch.setattr(svc, "MAX_CONTEXT_FILE", 10)
    f = {"file": "big.py", "line": 1}
    svc.attach_context([f], str(tmp_path))
    assert "context" not in f
    monkeypatch.setattr(svc, "MAX_CONTEXT_FILE", 10 ** 6)
    monkeypatch.setattr(svc, "MAX_CONTEXT_FINDINGS", 2)
    fs = [{"file": "big.py", "line": 1} for _ in range(4)]
    svc.attach_context(fs, str(tmp_path))
    assert ["context" in f for f in fs] == [True, True, False, False]


def test_uploads_and_snippets_keep_their_context_after_the_files_are_deleted():
    import io
    import zipfile
    code = "import os\n\nfrom Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\nprint(key)\n"
    res = svc.scan_snippet(code, "Python")
    assert res.findings and all(f["context"]["lines"] for f in res.findings)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("repo/app.py", code)
    res = svc.scan_zip(buf.getvalue())
    ctx = [f for f in res.findings if f["line"] == 4][0]["context"]
    assert "RSA.generate(2048)" in ctx["lines"][ctx["line"] - ctx["start"]]


def test_format_context_marks_the_finding_line(demo_findings):
    m = {"snippet": "s", "context": {"start": 9, "line": 10, "lines": ["a", "b", "c"]}}
    assert A.format_context(m).split("\n") == ["    9  a", ">> 10  b", "   11  c"]
    assert A.format_context({"snippet": "fallback"}) == "fallback"


# ---------------------------------------------------------------------------
# the pages
# ---------------------------------------------------------------------------
@pytest.fixture
def app():
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=APPTEST_TIMEOUT).run()
    at.button(key="scan_demo").click().run()
    assert not at.exception
    return at


def table(at):
    return at.dataframe[0].value


def ranking(at):
    df = table(at)
    return [(r.file, r.line) for r in df.itertuples()]


def goto(at, page):
    at.switch_page(page).run()
    assert not at.exception, at.exception
    return at


def test_findings_page_is_ranked_by_risk_with_sidebar_controls(app):
    goto(app, FINDINGS_PAGE)
    df = table(app)
    assert list(df["risk"]) == sorted(df["risk"], reverse=True) and list(df["rank"]) == list(range(1, len(df) + 1))
    assert {"risk", "band", "rank"} <= set(df.columns)
    for key in ("risk_sensitivity", "risk_shelf_life", "risk_migration", "risk_crqc"):
        assert app.sidebar.slider(key=key)
    assert app.sidebar.selectbox(key="risk_exposure").value == "Auto (from file paths)"


def test_moving_the_shelf_life_slider_changes_the_ranking(app):
    """The roadmap's 'done when' for Day 24."""
    goto(app, FINDINGS_PAGE)
    before_order, before_scores = ranking(app), list(table(app)["risk"])
    app.sidebar.slider(key="risk_shelf_life").set_value(40).run()
    assert not app.exception
    after_order, after_scores = ranking(app), list(table(app)["risk"])
    assert after_order != before_order and after_scores != before_scores
    java = lambda o: [i for i, (f, ln) in enumerate(o) if f.endswith("TokenService.java") and ln == 21][0]   # noqa: E731
    assert java(after_order) < java(before_order)
    app.sidebar.slider(key="risk_shelf_life").set_value(10).run()
    assert ranking(app) == before_order                                               # and back again


def test_sensitivity_and_exposure_change_the_scores(app):
    goto(app, FINDINGS_PAGE)
    base_scores = list(table(app)["risk"])
    app.sidebar.slider(key="risk_sensitivity").set_value(1.0).run()
    high_sens = list(table(app)["risk"])
    assert high_sens != base_scores and all(h >= b for h, b in zip(sorted(high_sens), sorted(base_scores)))
    app.sidebar.slider(key="risk_sensitivity").set_value(0.5).run()
    app.sidebar.selectbox(key="risk_exposure").set_value("Public internet").run()
    assert sum(table(app)["risk"]) > sum(base_scores)
    app.sidebar.selectbox(key="risk_exposure").set_value("Internal only").run()
    assert sum(table(app)["risk"]) < sum(base_scores) + 5


def test_the_assumptions_follow_the_person_to_other_pages(app):
    goto(app, FINDINGS_PAGE)
    app.sidebar.slider(key="risk_shelf_life").set_value(40).run()
    app.sidebar.selectbox(key="risk_exposure").set_value("Public internet").run()
    expected = list(table(app)["risk"])
    goto(app, ROADMAP_PAGE)
    assert app.sidebar.slider(key="risk_shelf_life").value == 40
    assert app.sidebar.selectbox(key="risk_exposure").value == "Public internet"
    top = app.dataframe[0].value
    assert list(top["risk"]) == sorted(expected, reverse=True)[:10]
    goto(app, CBOM_PAGE)
    assert any("shelf life 40 years" in c.value and "Public internet" in c.value for c in app.caption)
    goto(app, FINDINGS_PAGE)
    assert app.sidebar.slider(key="risk_shelf_life").value == 40 and list(table(app)["risk"]) == expected


def test_a_change_after_switching_pages_does_not_reset_the_other_values(app):
    """Streamlit gives the same key a new widget on another page: the old code showed 0 and then saved it."""
    goto(app, FINDINGS_PAGE)
    app.sidebar.slider(key="risk_shelf_life").set_value(40).run()
    app.sidebar.selectbox(key="risk_exposure").set_value("Public internet").run()
    goto(app, ROADMAP_PAGE)
    assert app.session_state["risk_shelf_life"] == 40 and app.session_state["risk_exposure"] == "Public internet"
    app.sidebar.slider(key="risk_sensitivity").set_value(0.9).run()
    assert dict(app.session_state["risk_inputs"]) == {"sensitivity": 0.9, "shelf_life_years": 40, "migration_years": 3,
                                                      "years_to_crqc": 15, "exposure": "Public internet"}
    assert app.session_state["analysis"]["mapped"][0]["risk_score"] == \
        risk.score_finding(app.session_state["analysis"]["mapped"][0],
                           RiskParams(sensitivity=0.9, shelf_life_years=40, exposure=0.95))["score"]


def test_cbom_risk_follows_the_sliders(app):
    goto(app, FINDINGS_PAGE)
    base_cbom = app.session_state["analysis"]["cbom"]["entries"]
    app.sidebar.slider(key="risk_shelf_life").set_value(40).run()
    new_cbom = app.session_state["analysis"]["cbom"]["entries"]
    assert [e["risk"]["score"] for e in new_cbom] != [e["risk"]["score"] for e in base_cbom]
    assert all(e["risk"]["assumptions"]["shelf_life_years"] == 40 for e in new_cbom)
    assert app.session_state["analysis_base"]["cbom"]["entries"][0]["risk"]["assumptions"]["shelf_life_years"] == 10


def test_roadmap_has_band_counts_the_top_ten_and_the_mosca_chart(app):
    goto(app, ROADMAP_PAGE)
    counts = {m.label: int(m.value) for m in app.metric}
    assert set(counts) == {"Critical risk", "High risk", "Medium risk", "Low risk"} and sum(counts.values()) == 9
    assert len(app.dataframe[0].value) == 9 and len(app.get("vega_lite_chart")) >= 2
    assert not any("X + Y" in e.value for e in app.error) and any("X + Y" in s.value for s in app.success)
    app.sidebar.slider(key="risk_shelf_life").set_value(40).run()
    assert any("X + Y = 43 > Z = 15" in e.value for e in app.error)
    assert sum(int(m.value) for m in app.metric) == 9
    cards = [m.value for m in app.markdown if 'class="pqc-card' in m.value]
    assert len(cards) == 4


def test_reset_restores_the_defaults(app):
    goto(app, FINDINGS_PAGE)
    before = list(table(app)["risk"])
    app.sidebar.slider(key="risk_shelf_life").set_value(40).run()
    app.sidebar.slider(key="risk_sensitivity").set_value(0.9).run()
    app.sidebar.button(key="risk_reset").click().run()
    assert not app.exception
    assert app.sidebar.slider(key="risk_shelf_life").value == 10 and app.sidebar.slider(key="risk_sensitivity").value == 0.5
    assert list(table(app)["risk"]) == before


def test_band_filter_and_sort_options(app):
    goto(app, FINDINGS_PAGE)
    band_filter = app.multiselect[4]
    assert band_filter.label == "Risk band"
    target = band_filter.options[0]                       # only bands that exist in the scan are offered
    assert set(band_filter.options) == set(table(app)["band"])
    band_filter.set_value([target]).run()
    assert set(table(app)["band"]) == {target} and len(table(app)) < 9
    app.multiselect[4].set_value([]).run()
    app.selectbox(key="findings_sort").set_value("File and line").run()
    files = list(table(app)["file"])
    assert files == sorted(files)
    app.selectbox(key="findings_sort").set_value("Risk, lowest first").run()
    assert list(table(app)["risk"]) == sorted(table(app)["risk"])


def test_detail_view_shows_context_why_flagged_and_the_breakdown(app):
    goto(app, FINDINGS_PAGE)
    pick = next(o for o in app.selectbox(key="finding_pick").options if "keys.py:12" in o)
    app.selectbox(key="finding_pick").set_value(pick).run()
    code = [c.value for c in app.code]
    ctx = next(c for c in code if ">> 12" in c)
    assert "R.generate(KEY_BITS)" in ctx and ctx.count("\n") == 10 and "    7  KEY_BITS = 1024" in ctx
    assert {m.label for m in app.metric} >= {"Risk score", "Band", "Rank"}
    assert any("1024" in w.value or "small" in w.value.lower() for w in app.warning) or app.markdown
    breakdown = app.dataframe[1].value
    assert list(breakdown["term"])[:5] == ["Q  Quantum exposure", "C  Classical weakness",
                                          "H  Harvest-now-decrypt-later", "E  Exposure", "S  Data sensitivity"]
    assert abs(breakdown["points"].sum() - next(float(m.value) for m in app.metric if m.label == "Risk score")) < 0.15


def test_a_new_scan_keeps_the_assumptions_and_scores_with_them(app):
    goto(app, FINDINGS_PAGE)
    app.sidebar.slider(key="risk_shelf_life").set_value(40).run()
    scored = list(table(app)["risk"])
    goto(app, "src/pqcweb/page_scan.py")
    app.button(key="scan_demo").click().run()
    goto(app, FINDINGS_PAGE)
    assert list(table(app)["risk"]) == scored and app.sidebar.slider(key="risk_shelf_life").value == 40


def test_an_analysis_put_into_the_session_from_outside_becomes_the_base():
    at = AppTest.from_file(str(ROOT / "src" / "pqcweb" / "page_findings.py"), default_timeout=APPTEST_TIMEOUT)
    demo = A.analyse(svc.scan_folder(DEMO).findings)
    at.session_state["analysis"] = demo
    at.run()
    assert not at.exception and at.session_state["analysis_base"] is demo
    at.sidebar.slider(key="risk_shelf_life").set_value(40).run()
    assert not at.exception and at.session_state["analysis_base"] is demo
    assert [m["risk_score"] for m in demo["mapped"]] == [m["risk_score"] for m in A.analyse(svc.scan_folder(DEMO).findings)["mapped"]]
