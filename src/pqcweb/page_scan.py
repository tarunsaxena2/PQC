"""Scan page: upload a zip, point at a folder, or try the demo repo."""
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from pqcweb import common  # noqa: E402
import scan_service as svc  # noqa: E402
from ingest import IngestError  # noqa: E402

common.header("Scan", "Find quantum-vulnerable cryptography in Python, Java and JavaScript / TypeScript code. "
                      "Uploaded code is only read as text, never run.")

tab_zip, tab_folder, tab_demo = st.tabs(["Upload zip", "Local folder", "Try demo repo"])

with tab_zip:
    up = st.file_uploader("Zip of a repository (max 50 MB)", type=["zip"])
    if st.button("Scan zip", disabled=up is None, key="scan_zip"):
        try:
            with st.spinner("Extracting and scanning..."):
                common.store_scan(svc.scan_zip(up.getvalue()), up.name)
        except IngestError as e:
            st.error("Upload rejected: " + str(e))

with tab_folder:
    folder = st.text_input("Folder path on this machine", key="folder_path")
    if st.button("Scan folder", key="scan_folder"):
        with st.spinner("Scanning..."):
            common.store_scan(svc.scan_folder(folder), folder)

with tab_demo:
    st.write("Scans a small bundled repo with Python, Java and JavaScript files. No input needed.")
    if st.button("Try demo repo", key="scan_demo"):
        common.store_scan(svc.scan_folder(common.DEMO_DIR), "demo repo")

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
        st.dataframe(df, width="stretch", hide_index=True)
        if s["unknown_size"]:
            st.caption("%d finding(s) have an unknown key size (shown empty)." % s["unknown_size"])
        st.success("Next: open **Findings**, **CBOM** or **Risk Roadmap** in the sidebar.")
