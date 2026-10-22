"""Shared bits for the website pages: paths, styling, session helpers."""
import os
import sys
import time

import streamlit as st

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
ROOT = os.path.dirname(SRC)
for _p in (SRC, os.path.join(ROOT, "notebook")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

DEMO_DIR = os.path.join(ROOT, "demo", "sample_repo")
DEMO_RESULTS = os.path.join(ROOT, "data", "demo_results.json")

CSS = """
<style>
.pqc-hero{background:linear-gradient(120deg,#2979ff,#7c4dff 55%,#ff4081);border-radius:16px;
 padding:22px 26px;margin:0 0 18px 0;color:#fff}
.pqc-hero h1{margin:0;font-size:1.9rem;color:#fff}
.pqc-hero p{margin:6px 0 0 0;opacity:.92}
.pqc-card{border:1px solid #d9deef;border-radius:12px;padding:14px 16px;background:#f7f8fd}
.pqc-card b{font-size:1.5rem}
.pqc-p0{border-left:6px solid #e53935}.pqc-p1{border-left:6px solid #fb8c00}
.pqc-p2{border-left:6px solid #fdd835}.pqc-p3{border-left:6px solid #43a047}
</style>
"""


def header(title, subtitle=""):
    st.markdown(CSS, unsafe_allow_html=True)
    sub = "<p>%s</p>" % subtitle if subtitle else ""
    st.markdown('<div class="pqc-hero"><h1>%s</h1>%s</div>' % (title, sub), unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# risk assumptions: the sidebar sliders (Day 24)
# ---------------------------------------------------------------------------
RISK_DEFAULTS = {"sensitivity": 0.5, "shelf_life_years": 10, "migration_years": 3, "years_to_crqc": 15,
                 "exposure": "Auto (from file paths)"}
RISK_KEYS = {"sensitivity": "risk_sensitivity", "shelf_life_years": "risk_shelf_life",
             "migration_years": "risk_migration", "years_to_crqc": "risk_crqc", "exposure": "risk_exposure"}


def risk_inputs():
    """The person's current assumptions. They live outside the widgets so they survive page changes
    (Streamlit forgets the state of a widget that is not drawn on the page being shown)."""
    return st.session_state.setdefault("risk_inputs", dict(RISK_DEFAULTS))


def get_risk_params():
    from risk import RiskParams
    from pqcweb.analysis import EXPOSURE_CHOICES
    d = risk_inputs()
    return RiskParams(sensitivity=float(d["sensitivity"]), shelf_life_years=float(d["shelf_life_years"]),
                      migration_years=float(d["migration_years"]), years_to_crqc=float(d["years_to_crqc"]),
                      exposure=EXPOSURE_CHOICES.get(d["exposure"]))


def _save_risk_inputs():
    d = risk_inputs()
    for field, key in RISK_KEYS.items():
        if key in st.session_state:
            d[field] = st.session_state[key]


def _reset_risk_inputs():
    st.session_state["risk_inputs"] = dict(RISK_DEFAULTS)
    for field, key in RISK_KEYS.items():
        st.session_state[key] = RISK_DEFAULTS[field]


def risk_sidebar():
    """Draw the risk assumptions in the sidebar and return the RiskParams they describe."""
    from pqcweb.analysis import EXPOSURE_CHOICES
    d = risk_inputs()
    # Always set the widgets from the stored values, never "only when missing": on another page the same key
    # belongs to a new widget (Streamlit ids include the page), which would start at its minimum and a later
    # change would then silently save that minimum. A change made on this page was already saved by its
    # on_change callback, which runs before this script does.
    for field, key in RISK_KEYS.items():
        st.session_state[key] = d[field]
    with st.sidebar:
        st.subheader("Risk assumptions")
        st.caption("Change a value and every score and ranking is recomputed.")
        st.slider("Data sensitivity", 0.0, 1.0, step=0.05, key=RISK_KEYS["sensitivity"], on_change=_save_risk_inputs,
                  help="0 = public data, 1 = secrets, personal or financial data.")
        st.slider("Data shelf life (years)", 0, 50, key=RISK_KEYS["shelf_life_years"], on_change=_save_risk_inputs,
                  help="How long the encrypted data must stay secret.")
        st.selectbox("System exposure", list(EXPOSURE_CHOICES), key=RISK_KEYS["exposure"],
                     on_change=_save_risk_inputs,
                     help="How reachable the system is. Auto judges only by file paths (auth, api, tests...) and callers.")
        with st.expander("Mosca assumptions"):
            st.slider("Years to migrate this system", 0, 15, key=RISK_KEYS["migration_years"],
                      on_change=_save_risk_inputs)
            st.slider("Years until a quantum computer breaks RSA/ECC", 5, 40, key=RISK_KEYS["years_to_crqc"],
                      on_change=_save_risk_inputs, help="An assumption, not a forecast. Estimates vary widely.")
        st.button("Reset assumptions", on_click=_reset_risk_inputs, key="risk_reset")
    return get_risk_params()


def risk_caption():
    """One line saying which assumptions the numbers on a page were computed with."""
    p = get_risk_params()
    d = risk_inputs()
    st.caption("Scored with sensitivity %g, data shelf life %g years, migration %g years, quantum computer in %g "
               "years, exposure: %s. Change them in the sidebar of Findings or Risk Roadmap."
               % (p.sensitivity, p.shelf_life_years, p.migration_years, p.years_to_crqc, d["exposure"]))


def get_analysis():
    """The scan's analysis, scored with the current risk assumptions (None before a scan).

    st.session_state["analysis"] is what the pages read. It is rescored when the assumptions change; the
    unscored original is kept as "analysis_base". Anything else that puts a new analysis in the session
    becomes the new base.
    """
    from pqcweb.analysis import rescore
    ss = st.session_state
    shown = ss.get("analysis")
    if shown is None:
        return None
    if ss.get("analysis_base") is None or shown is not ss.get("_analysis_shown"):
        ss["analysis_base"] = shown                      # a new scan, or an analysis injected from outside
        ss["_analysis_shown"], ss["_analysis_params"] = shown, None
    params = get_risk_params()
    if ss.get("_analysis_params") != params:
        shown = rescore(ss["analysis_base"], params)
        ss["analysis"] = ss["_analysis_shown"] = shown
        ss["_analysis_params"] = params
    return ss["analysis"]


def require_scan():
    """Return the analysis dict, or tell the person to scan first and stop the page."""
    a = get_analysis()
    if a is None:
        st.info("No scan yet. Open the **Scan** page and scan a zip, a folder or the demo repo.")
        st.stop()
    return a


def store_scan(result, label):
    """Run the analysis once per scan and keep everything in the session."""
    from pqcweb.analysis import analyse
    st.session_state["scan_result"] = result
    st.session_state["scan_label"] = label
    st.session_state["analysis"] = analyse(result.findings, get_risk_params())
    st.session_state["analysis_base"] = None             # get_analysis() makes the new analysis the base
    st.session_state.pop("triage", None)                 # AI answers belong to the scan they were asked about


# ---------------------------------------------------------------------------
# caching and progress (Day 23)
# ---------------------------------------------------------------------------
# st.cache_data: the same zip (same bytes) or the same snippet is scanned once per hour, for everybody.
# A rejected archive raises IngestError, and errors are not cached.
@st.cache_data(ttl=3600, max_entries=8, show_spinner=False)
def cached_scan_zip(data, symlinks="reject"):
    import scan_service as svc
    return svc.scan_zip(data, symlinks=symlinks)


@st.cache_data(ttl=3600, max_entries=16, show_spinner=False)
def cached_scan_snippet(text, language):
    import scan_service as svc
    return svc.scan_snippet(text, language)


def progress_bar(text="Starting..."):
    """(bar, update): update(fraction, text) moves the bar; bar.empty() removes it."""
    bar = st.progress(0.0, text=text)

    def update(fraction, label):
        bar.progress(min(max(float(fraction), 0.0), 1.0), text=label)
    return bar, update


GITHUB_CACHE_SECONDS = 600
GITHUB_CACHE_MAX = 5


def github_scan(url, update=None):
    """Scan a GitHub repository for this session. Returns (ScanResult, label, from_cache).

    The same repository (and branch) asked for again within 10 minutes is not downloaded again: GitHub
    limits anonymous requests, and a slow connection should not pay twice. The scan of the downloaded
    bytes goes through cached_scan_zip. Raises IngestError.
    """
    import ingest
    import scan_service as svc
    owner, repo, refs = ingest.parse_github_url(url)            # raises IngestError for a bad URL
    key = (owner.lower(), repo.lower(), tuple(refs))
    cache = st.session_state.setdefault("gh_cache", {})
    hit = cache.get(key)
    if hit and time.time() - hit[0] < GITHUB_CACHE_SECONDS:
        if update:
            update(1.0, "Using the result from a few minutes ago.")
        return hit[2], hit[1], True
    data, label = svc.download_github(url, progress=update)
    if update:
        update(0.55, "Checking, extracting and scanning...")
    result = cached_scan_zip(data, "skip")
    cache[key] = (time.time(), label, result)
    for old in sorted(cache, key=lambda k: cache[k][0])[:-GITHUB_CACHE_MAX]:
        del cache[old]
    return result, label, False


# ---------------------------------------------------------------------------
# exports (Day 26)
# ---------------------------------------------------------------------------
def export_files(a, label=None):
    """Every download file for the analysis `a`, built once and kept in the session.

    {name: bytes, or None when that file could not be built}. It is rebuilt when the analysis changes, which
    includes a change of the risk assumptions (the analysis is rescored), so the files always match the screen.
    """
    import datetime
    import exports
    from pqcweb.analysis import mosca  # noqa: F401  (keeps the import graph explicit)
    import cbom as cbom_mod
    ss = st.session_state
    key = (id(a), label)
    cached = ss.get("_exports")
    if cached and cached[0] == key:
        return cached[1]
    params = get_risk_params()
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    builders = {
        "findings.csv": lambda: exports.as_download(exports.findings_csv(a["mapped"])),
        "cbom.csv": lambda: exports.as_download(exports.cbom_csv(a["cbom"])),
        "cbom.json": lambda: exports.cbom_json(a["cbom"]).encode("utf-8"),
        "cbom.cdx.json": lambda: exports.cyclonedx_json(a, label, params, timestamp=now).encode("utf-8"),
        "cbom.md": lambda: cbom_mod.render_markdown(a["cbom"]).encode("utf-8"),
        "report.pdf": lambda: exports.report_pdf(a, label, params),
    }
    files, errors = {}, {}
    for name, build in builders.items():
        try:
            files[name] = build()
        except Exception as exc:                             # one broken export must not break the page
            files[name] = None
            if isinstance(exc, ModuleNotFoundError):
                errors[name] = ("the package '%s' is not installed here. Run: pip install -r requirements.txt"
                                % (exc.name or "?"))
            else:
                errors[name] = "%s: %s" % (type(exc).__name__, str(exc)[:200])
    ss["_exports"] = (key, files)
    ss["_export_errors"] = errors
    return files


def download_button(label, data, file_name, mime, key, name=None):
    """A download button that does not rerun the page, or a note (with the reason) when the file could not be built.

    `name` is the key of the file in export_files(), used to look up why it failed."""
    if data is None:
        why = st.session_state.get("_export_errors", {}).get(name)
        st.caption("%s: could not be built for this scan%s" % (label, " (" + why + ")." if why else "."))
        return
    st.download_button(label, data, file_name, mime, key=key, on_click="ignore")


# ---------------------------------------------------------------------------
# optional AI triage (Day 27)
# ---------------------------------------------------------------------------
def llm_client():
    """A Claude client when an API key is configured (secrets.toml or the environment), else None."""
    import llm_triage

    def secret(name):
        try:
            return st.secrets.get(name)
        except Exception:                                    # no secrets file
            return None
    return llm_triage.make_client(secret)


@st.cache_resource
def triage_cache():
    """Answers already paid for, shared by all sessions (bounded). The key is a hash of model and prompt."""
    import llm_triage
    return llm_triage.BoundedCache()
