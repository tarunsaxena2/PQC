"""PQC Migration Advisor website. Run with:  streamlit run streamlit_app.py

Two dashboards in one app (they share the same scan in the session):
  - Pipeline Simulation: one page, six stages in project-pipeline order (src/pqcweb/page_pipeline.py)
  - Detailed Dashboard: the full pages (Scan, Findings, CBOM, Risk Roadmap, Patches, Shor's demo, About)
"""
import streamlit as st

st.set_page_config(page_title="PQC Migration Advisor", page_icon="🔐", layout="wide")

pages = {
    "Pipeline Simulation": [
        st.Page("src/pqcweb/page_pipeline.py", title="Pipeline Simulation", icon="▶️"),
    ],
    "Detailed Dashboard": [
        st.Page("src/pqcweb/page_scan.py", title="Scan", icon="🔎", default=True),
        st.Page("src/pqcweb/page_findings.py", title="Findings", icon="📋"),
        st.Page("src/pqcweb/page_cbom.py", title="CBOM", icon="🧾"),
        st.Page("src/pqcweb/page_roadmap.py", title="Risk Roadmap", icon="🗺️"),
        st.Page("src/pqcweb/page_risk_score.py", title="Risk Score (Phase 2)", icon="📊"),
        st.Page("src/pqcweb/page_quantum_lab.py", title="Quantum Lab", icon="🔬"),
        st.Page("src/pqcweb/page_analyzer.py", title="Stego Analyzer", icon="🔍"),
        st.Page("src/pqcweb/page_advisor.py", title="PQC Advisor", icon="🧭"),
        st.Page("src/pqcweb/page_before_after.py", title="Before and After", icon="📉"),
        st.Page("src/pqcweb/page_patches.py", title="Migration Patches", icon="🛠️"),
        st.Page("src/pqcweb/page_shor.py", title="Shor's Demo & Qubit Calculator", icon="⚛️"),
        st.Page("src/pqcweb/page_about.py", title="About & Limits", icon="ℹ️"),
    ],
}
st.navigation(pages).run()
