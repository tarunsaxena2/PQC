"""CBOM page: the Cryptographic Bill of Materials for the scanned code."""
import json
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from pqcweb import common  # noqa: E402
import cbom as cbom_mod  # noqa: E402

common.header("CBOM", "Cryptographic Bill of Materials: one entry per algorithm and key size.")
a = common.require_scan()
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

st.subheader("Download")
d1, d2 = st.columns(2)
d1.download_button("CBOM as JSON", json.dumps(cb, indent=2), "cbom.json", "application/json", key="dl_cbom_json")
d2.download_button("CBOM as Markdown", cbom_mod.render_markdown(cb), "cbom.md", "text/markdown", key="dl_cbom_md")
st.caption("CSV, CycloneDX and a PDF report arrive with the export step.")
