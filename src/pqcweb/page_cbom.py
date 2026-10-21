"""CBOM page: the Cryptographic Bill of Materials for the scanned code."""
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from pqcweb import common  # noqa: E402

common.header("CBOM", "Cryptographic Bill of Materials: one entry per algorithm and key size.")
a = common.require_scan()
common.risk_caption()
cb = a["cbom"]
entries = cb.get("entries", [])

c1, c2, c3 = st.columns(3)
c1.metric("CBOM entries", len(entries))
c2.metric("Findings covered", cb.get("finding_count", len(a["mapped"])))
c3.metric("Unmapped", len(cb.get("unmapped", [])) + len(a["unmapped"]))
for note in cb.get("notes", [])[:1]:
    st.caption(note)
if not entries:
    st.info("No CBOM entries for this scan.")
    st.stop()

st.dataframe(pd.DataFrame([{
    "id": e["id"], "project": e["project"], "primitive": e["primitive"],
    "key_size_bits": e["key_size_bits"], "size_status": e["size_status"],
    "quantum": e["quantum_risk"]["algorithm"], "impact": e["quantum_risk"]["impact"],
    "padding": e["padding_risk"]["status"], "recommended": e["recommended_pqc"]["algorithm"],
    "locations": len(e["files"]),
} for e in entries]), width="stretch", hide_index=True)

pick = st.selectbox("Entry details", [e["id"] + "  " + e["primitive"] for e in entries], key="cbom_pick")
e = entries[[x["id"] + "  " + x["primitive"] for x in entries].index(pick)]
st.write("**Where:** " + ", ".join(e["files"]))
st.write("**Why PQC:** " + e["recommended_pqc"]["rationale"])
with st.expander("Raw entry (JSON)"):
    st.json(e)

st.subheader("Export")
files = common.export_files(a, st.session_state.get("scan_label"))
r1 = st.columns(3)
with r1[0]:
    common.download_button("Ranked findings (CSV)", files["findings.csv"], "pqc_findings.csv", "text/csv", "dl_findings_csv", name="findings.csv")
with r1[1]:
    common.download_button("CBOM as CSV", files["cbom.csv"], "cbom.csv", "text/csv", "dl_cbom_csv", name="cbom.csv")
with r1[2]:
    common.download_button("Manager report (PDF)", files["report.pdf"], "pqc_report.pdf", "application/pdf", "dl_report_pdf", name="report.pdf")
r2 = st.columns(3)
with r2[0]:
    common.download_button("CBOM as JSON", files["cbom.json"], "cbom.json", "application/json", "dl_cbom_json", name="cbom.json")
with r2[1]:
    common.download_button("CycloneDX 1.6 (JSON)", files["cbom.cdx.json"], "cbom.cdx.json", "application/vnd.cyclonedx+json",
                           "dl_cbom_cdx", name="cbom.cdx.json")
with r2[2]:
    common.download_button("CBOM as Markdown", files["cbom.md"], "cbom.md", "text/markdown", "dl_cbom_md", name="cbom.md")
st.caption("The JSON follows this project's CBOM schema. The CycloneDX file uses the CycloneDX 1.6 cryptographic-asset "
           "format, one asset per CBOM entry, so other tools can read it. Every file is made with the assumptions shown "
           "above.")
