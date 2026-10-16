"""Standalone Scan page (kept for `streamlit run src/scan_page.py`).

The full website is `streamlit run streamlit_app.py`.
"""
import os
import runpy

import streamlit as st

try:
    st.set_page_config(page_title="PQC Scan", page_icon="🔐", layout="wide")
except st.errors.StreamlitAPIException:
    pass
runpy.run_path(os.path.join(os.path.dirname(os.path.abspath(__file__)), "pqcweb", "page_scan.py"),
               run_name="__main__")
