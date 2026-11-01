"""PQC Advisor page: for each layer of each project, what to replace it with, the parameter set, sizes and the reason."""
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ROOT = os.path.dirname(_SRC)
for _p in (_SRC, _ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from pqcweb import common  # noqa: E402
from src import before_after_export as export  # noqa: E402
from src import pqc_advisor as adv  # noqa: E402

LABELS = {"image": "Image project (Final-Year-project-part1)", "video": "Video project (Secure-Video-Steganography)"}

common.header("PQC Advisor", "What to replace, with which parameter set, how big it is, and why. Read from data/pqc_recommendations.json.")

choice = st.radio("Project", ["both", "image", "video"], horizontal=True, key="advisor_project",
                  format_func=lambda k: "Both projects" if k == "both" else LABELS[k])
keys = list(adv.PROJECTS) if choice == "both" else [choice]
advice = {k: adv.advise_project(k) for k in adv.PROJECTS}          # exports always hold both projects
overhead = adv.hybrid_overhead_bytes()
st.metric("Hybrid blob overhead (KEM ciphertext + nonce + tag)", f"{overhead} bytes")

for key in keys:
    st.subheader(LABELS[key])
    for layer, e in advice[key].items():
        with st.container(border=True):
            left, right = st.columns([3, 2])
            left.markdown(f"**{layer}**  ·  status: `{e['status']}`  ·  priority: `{e.get('priority')}`")
            left.markdown(f"**Now:** {e['current']}")
            left.markdown(f"**Replace with:** {e['technique']}")
            left.markdown(f"**Parameter set:** {e.get('parameter_set') or 'none (symmetric key sizes only)'}  ·  **Standard:** {e.get('standard')}")
            left.markdown(f"**Why:** {e['reason']}")
            rows = [{"item": name, **{k: v for k, v in vals.items() if k != "measured"}} for name, vals in e["sizes"].items()]
            right.caption("Sizes in bytes")
            right.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")

with st.expander("All parameter sets (bytes)"):
    st.dataframe(pd.DataFrame([{"name": n, **{k: v for k, v in row.items() if k != "measured"}}
                               for n, row in adv.load_recommendations()["sizes_bytes"].items()]), hide_index=True)
    st.caption("Sizes follow FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA). kyber-py is a reference implementation, "
               "not hardened: production use needs liboqs-python.")

c1, c2 = st.columns(2)
c1.download_button("Download CSV", export.advisor_csv(advice), "pqc_advisor.csv", "text/csv", key="advisor_csv", on_click="ignore")
sizes_rows = [["name", "public key", "secret key", "ciphertext / signature"]] + [
    [n, r.get("public_key", "-"), r.get("secret_key", "-"), r.get("ciphertext", r.get("signature", "-"))]
    for n, r in adv.load_recommendations()["sizes_bytes"].items()]
c2.download_button("Download PDF", export.advisor_pdf(advice, sizes_rows), "pqc_advisor.pdf", "application/pdf",
                   key="advisor_pdf", on_click="ignore")
