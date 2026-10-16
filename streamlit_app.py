"""PQC Migration Advisor website. Run with:  streamlit run streamlit_app.py

Pages live in src/pqcweb/. The Scan page is the default; the other pages read
the scan that is kept in the session.
"""
import streamlit as st

st.set_page_config(page_title="PQC Migration Advisor", page_icon="🔐", layout="wide")

pages = [
    st.Page("src/pqcweb/page_scan.py", title="Scan", icon="🔎", default=True),
    st.Page("src/pqcweb/page_findings.py", title="Findings", icon="📋"),
    st.Page("src/pqcweb/page_cbom.py", title="CBOM", icon="🧾"),
    st.Page("src/pqcweb/page_roadmap.py", title="Risk Roadmap", icon="🗺️"),
    st.Page("src/pqcweb/page_patches.py", title="Migration Patches", icon="🛠️"),
    st.Page("src/pqcweb/page_shor.py", title="Shor's Demo & Qubit Calculator", icon="⚛️"),
    st.Page("src/pqcweb/page_about.py", title="About & Limits", icon="ℹ️"),
]
st.navigation(pages).run()
