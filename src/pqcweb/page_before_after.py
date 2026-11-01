"""Before and After page: shows the result of src/risk_before_after.py (the same risk engine on the migrated layers).

This page only displays and exports outputs/risk_before_after.json. It scores nothing itself.
"""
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
from src import risk_view  # noqa: E402

common.header("Before and After", "The same risk engine and weights on the original layers and on the migrated layers.")
st.caption("A heuristic score from stated weights and assumptions, not a probability. Higher means riskier.")

ba = risk_view.load_json(risk_view.BEFORE_AFTER_PATH)
if ba is None:
    st.info("Run `python -m src.risk_pipeline --project both` and then `python -m src.risk_before_after` first.")
    st.stop()

a = ba.get("assumptions", {})
st.caption(f"Weights {ba.get('weights_version')}  ·  X={a.get('X')}  Y={a.get('Y')}  Z={a.get('Z')}  ·  {a.get('status', '')}")
st.caption(ba.get("label", ""))

chart = {}
for proj in ba["projects"]:
    st.subheader(proj["project"])
    b, af = proj["before"], proj["after"]
    m1, m2, m3 = st.columns(3)
    m1.metric("Before (overall %)", round(b["overall"], 1), b["band"], delta_color="off")
    m2.metric("After (overall %)", round(af["overall"], 1), af["band"], delta_color="off")
    m3.metric("Drop (points)", round(proj["drop"], 1))
    chart[proj["project"]] = {"Before": round(b["overall"], 1), "After": round(af["overall"], 1)}
    rows = [{"layer": risk_view.LAYER_TITLES.get(n, n), "before Q": round(l["before"]["quantum"], 1),
             "before C": round(l["before"]["classical"], 1), "before overall": round(l["before"]["overall"], 1),
             "before band": l["before"]["band"], "after Q": round(l["after"]["quantum"], 1),
             "after C": round(l["after"]["classical"], 1), "after overall": round(l["after"]["overall"], 1),
             "after band": l["after"]["band"], "drop": round(l["drop"], 1), "replaced by": l["replacement"]}
            for n, l in proj["layers"].items()]
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    with st.expander("Why the after score is not zero (factors after migration)"):
        st.dataframe(pd.DataFrame([{"layer": n, **{k: v for k, v in l["after_factors"].items() if v is not None}}
                                   for n, l in proj["layers"].items()]), hide_index=True)
    if proj.get("partial"):
        st.caption("Partial: layers that were not scored are left out of both totals.")

st.bar_chart(pd.DataFrame(chart).T)
c1, c2 = st.columns(2)
c1.download_button("Download CSV", export.before_after_csv(ba), "risk_before_after.csv", "text/csv", key="ba_csv", on_click="ignore")
c2.download_button("Download PDF", export.before_after_pdf(ba), "risk_before_after.pdf", "application/pdf", key="ba_pdf", on_click="ignore")
