"""Stego Analyzer page: upload a stego image from our projects; see the method, the cipher, the risk and the recommendation."""
import json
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
from stego_analyzer import pipeline, report as rpt  # noqa: E402

common.header("Stego Analyzer", "Upload a stego image made by the image or the video project. The analyzer finds the hiding method, "
              "identifies the cipher, scores the risk with the same engine as the Risk Score page and recommends a migration.")
st.caption("It understands only the formats of this project and says 'not recognised' for anything else. "
           "A result of 'nothing recognised' does not prove an image is clean.")

upload = st.file_uploader("Stego image (PNG, BMP or TIFF keep the hidden data; JPEG usually destroys it)", key="sa_file")
key_text = st.text_input("RSA public key as e,n (optional: gives the exact modulus size and lets Shor take N from it)", key="sa_key")
shor = st.checkbox("Run the real Shor circuit on the Aer simulator when N is toy size (up to 35; N = 15 takes about 20 s, N = 21 about a minute)",
                   key="sa_shor")
keyless = st.checkbox("No key? Try to read the message from the image alone (RSA blocks with a modulus of 16 bits or less; a classical search, "
                      "not quantum)", value=True, key="sa_keyless")

if upload is None:
    st.info("Choose an image to analyse. A test set can be made with `python extras/make_analyzer_testset.py`.")
    st.stop()
try:
    public_key = pipeline.parse_public_key(key_text)
except ValueError as err:
    st.error(f"The public key could not be read: {err}")
    st.stop()

with st.spinner("Analysing..."):
    report = pipeline.analyze(upload, public_key, shor=shor, keyless=keyless)

{"recognised": st.success, "unrecognised": st.warning}[report["status"]](report["headline"])
if report["input"].get("note"):
    st.caption(report["input"]["note"])

left, right = st.columns(2)
rows = [(f, "" if v is None else str(v)) for f, v in rpt.summary_rows(report)[2:]]
left.dataframe(pd.DataFrame(rows, columns=["field", "value"]), hide_index=True, width="stretch")
if report.get("risk"):
    r = report["risk"]
    c1, c2, c3 = right.columns(3)
    c1.metric("Quantum %", r["quantum"])
    c2.metric("Classical %", r["classical"])
    c3.metric("Overall %", r["overall"], r["band"], delta_color="off")
    right.dataframe(pd.DataFrame([{"Z (years)": s["Z"], "overall %": s["overall"], "band": s["band"]} for s in r["z_scenarios"]]),
                    hide_index=True, width="stretch")
    right.caption(f"{r['basis']}. Weights {r['weights_version']}. A heuristic, not a probability.")
q = report.get("quantum") or {}
if q.get("status") == "run":
    right.success(f"{q['label']}: N = {q['factors'][0]} x {q['factors'][1]} found in {q['attempts']} attempt(s)"
                  + (f"; message recovered: {q['message']!r}" if q.get("message") is not None else ""))
elif q.get("status") in ("not_run", "failed"):
    right.info(q["label"])
kl = report.get("keyless")
if kl:
    if kl.get("message") is not None:
        (right.success if kl["status"] == "recovered" else right.warning)(
            f"Message {'read' if kl['status'] == 'recovered' else 'best guess'} without the key: {kl['message']!r}. {kl['label']}.")
    else:
        right.info(f"Key-free search: {kl['status']}. " + " ".join(kl.get("notes") or []))
    qc = kl.get("quantum_confirmation")
    if qc:
        (right.success if qc["confirmed"] else right.warning)(
            f"Shor confirmation ({qc.get('label')}): " + (f"factors {qc['factors'][0]} x {qc['factors'][1]} give the same key"
                                                         if qc["confirmed"] else f"not confirmed ({qc['state']})"))
    if kl.get("candidates"):
        with right.expander("Candidate keys and texts found without the key"):
            st.dataframe(pd.DataFrame([{"text": c["message"], "n": c["n"], "p x q": f"{c['p']} x {c['q']}", "e": c["e"],
                                        "e exact": c["e_known"], "layout": c["layout"], "English score": round(c["score"], 2)}
                                       for c in kl["candidates"]]), hide_index=True, width="stretch")
with st.expander("How this was decided"):
    for mech, t in report["method"]["tried"].items() if report.get("method") else []:
        st.write(f"**{mech}**: {'accepted' if t['accepted'] else 'rejected'}: {t['why']}")
    for line in (report.get("cipher") or {}).get("evidence", []):
        st.write(f"- {line}")
with st.expander("Limits"):
    for line in report["limits"]:
        st.write(f"- {line}")

d1, d2, d3 = st.columns(3)
d1.download_button("Download JSON", json.dumps(report, indent=2, default=str).encode("utf-8"), "analyzer_report.json",
                   "application/json", key="sa_json", on_click="ignore")
d2.download_button("Download CSV", rpt.to_csv_bytes(report), "analyzer_report.csv", "text/csv", key="sa_csv", on_click="ignore")
d3.download_button("Download PDF", rpt.to_pdf_bytes(report), "analyzer_report.pdf", "application/pdf", key="sa_pdf", on_click="ignore")
