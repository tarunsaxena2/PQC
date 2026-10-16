"""Shared bits for the website pages: paths, styling, session helpers."""
import os
import sys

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


def get_analysis():
    return st.session_state.get("analysis")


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
    st.session_state["analysis"] = analyse(result.findings)
