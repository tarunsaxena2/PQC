"""Risk Score page (Phase 2): quantum %, classical % and overall % per project and layer, from real outputs."""
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

import risk_view  # noqa: E402
from pqcweb import common  # noqa: E402

common.header("Risk Score (Phase 2)", "Quantum %, classical % and overall % per project and layer. "
                                      "A transparent weighted score, not a probability.")

scores = risk_view.load_json(risk_view.SCORES_PATH)
if scores is None:
    st.info("No scores yet. Run `python -m src.risk_pipeline --project both` to create outputs/risk_scores.json.")
    st.stop()

a = scores["assumptions"]
st.warning(f"Assumptions X = {a['X']}, Y = {a['Y']}, Z = {a['Z']} years: {a.get('status', 'no status given')}. "
           f"Weights {scores['weights_version']}. Scanner {scores.get('scanner_version')}, code {scores['code']['commit']}"
           f"{' (uncommitted changes)' if scores['code'].get('dirty') else ''}.")
st.caption(scores["label"])

st.subheader("Projects")
cols = st.columns(len(scores["projects"]))
for col, project in zip(cols, scores["projects"]):
    ps = project["project_score"]
    col.metric(project["project"], "not scored" if ps is None else f"{ps['overall']:.1f} % {ps['band']}")
    if project["partial"]:
        col.caption("Partial: some layers are not scored yet.")
st.dataframe(pd.DataFrame(risk_view.project_rows(scores)), hide_index=True)

st.subheader("Layers")
st.dataframe(pd.DataFrame(risk_view.layer_rows(scores)), hide_index=True)

st.subheader("Factor breakdown")
for project in scores["projects"]:
    for name in risk_view.LAYER_ORDER:
        layer = project["layers"][name]
        if layer["status"] == "scored":
            with st.expander(f"{project['project']} - {risk_view.LAYER_TITLES[name]}"):
                st.dataframe(pd.DataFrame(risk_view.factor_rows(layer)), hide_index=True)
                if layer.get("rationale"):
                    st.caption(layer["rationale"])
                if layer.get("source"):
                    st.caption("Source: " + layer["source"])

st.subheader("Z = 5, 10, 20 years (overall %)")
st.dataframe(pd.DataFrame(risk_view.z_rows(scores)), hide_index=True)

before_after = risk_view.load_json(risk_view.BEFORE_AFTER_PATH)
st.subheader("Before and after migration")
if before_after is None:
    st.info("Run `python -m src.risk_before_after` to score the migrated configuration with the same engine.")
else:
    st.dataframe(pd.DataFrame(risk_view.before_after_rows(before_after)), hide_index=True)
    st.caption(before_after["label"])

sensitivity = risk_view.load_json(risk_view.SENSITIVITY_PATH)
st.subheader("Sensitivity to the weights")
if sensitivity is None:
    st.info("Run `python -m src.risk_sensitivity` to create the sensitivity study.")
else:
    st.caption(f"{sensitivity['weight_sets']} weight sets: each weight changed by {int(sensitivity['delta'] * 100)} percent one at a time, "
               f"plus {sensitivity['random_draws']} random draws; every set scored at Z = {sensitivity['Z_scenarios']}.")
    st.dataframe(pd.DataFrame(risk_view.sensitivity_rows(sensitivity)), hide_index=True)
    st.dataframe(pd.DataFrame(risk_view.ranking_rows(sensitivity)), hide_index=True)
    st.caption(sensitivity["limits"])

st.subheader("Limits")
st.markdown("""
- The score ranks and compares. It is **not a probability** that anyone will attack the system.
- The weights are our choice and are not fitted to data; the sensitivity study shows how far the answer moves.
- X, Y, Z and exposure are assumptions until sir agrees them. Every result above uses provisional values.
- The inputs of the video frame key and CRC32 layers are our proposals (plan v3 does not give them).
- Quantum results elsewhere in this project are Aer simulator, toy size.
""")
