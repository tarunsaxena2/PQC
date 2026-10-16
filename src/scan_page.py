"""
scan_page.py - Scan page v0 (Solo plan, Day 5).

Pick a folder, upload a zip or try the sample files; the scanner runs and the
findings appear in a table.

    streamlit run src/scan_page.py
"""
import os
import sys

import pandas as pd
import streamlit as st

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import scan_service as svc  # noqa: E402
from ingest import IngestError  # noqa: E402

DEMO_DIR = os.path.join(ROOT, "tests", "fixtures")

st.set_page_config(page_title="PQC Scan", page_icon="🔐", layout="wide")
st.title("🔐 PQC Migration Advisor: Scan")
st.caption("Finds quantum-vulnerable cryptography in source code. Uploaded code is "
           "only read as text. It is never run.")

tab_zip, tab_folder, tab_demo = st.tabs(["Upload zip", "Local folder", "Try demo files"])

result = None
label = ""

with tab_zip:
    up = st.file_uploader("Zip of a repository (max 50 MB)", type=["zip"])
    if st.button("Scan zip", disabled=up is None, key="scan_zip"):
        try:
            with st.spinner("Extracting and scanning..."):
                result = svc.scan_zip(up.getvalue())
            label = up.name
        except IngestError as e:
            st.error("Upload rejected: " + str(e))

with tab_folder:
    folder = st.text_input("Folder path on this machine", key="folder_path")
    if st.button("Scan folder", key="scan_folder"):
        with st.spinner("Scanning..."):
            result = svc.scan_folder(folder)
        label = folder

with tab_demo:
    st.write("Scans the sample files in `tests/fixtures` (Python crypto examples).")
    if st.button("Try demo files", key="scan_demo"):
        result = svc.scan_folder(DEMO_DIR)
        label = "demo files"

if result is not None:
    st.session_state["scan_result"] = result
    st.session_state["scan_label"] = label

result = st.session_state.get("scan_result")
if result is not None:
    s = svc.summarize(result)
    st.subheader("Results: " + st.session_state.get("scan_label", ""))
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Findings", s["findings"])
    c2.metric("Files scanned", s["files_scanned"])
    c3.metric("Files skipped", s["files_skipped"])
    c4.metric("Scan time (s)", s["seconds"])
    for msg in s["errors"]:
        st.warning(msg)
    if s["findings"] == 0:
        st.info("No cryptographic findings in the scanned files.")
    else:
        df = pd.DataFrame(svc.findings_rows(result.findings))
        left, right = st.columns(2)
        prims = left.multiselect("Primitive", sorted(df["primitive"].dropna().unique()))
        confs = right.multiselect("Confidence", sorted(df["confidence"].dropna().unique()))
        if prims:
            df = df[df["primitive"].isin(prims)]
        if confs:
            df = df[df["confidence"].isin(confs)]
        st.dataframe(df, use_container_width=True, hide_index=True)
        if s["unknown_size"]:
            st.caption("%d finding(s) have an unknown key size (shown empty)."
                       % s["unknown_size"])
