"""Quantum Lab page: the evidence behind every quantum result. Aer simulator, toy size."""
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ROOT = os.path.dirname(_SRC)
for _path in (_SRC, _ROOT):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from pqcweb import common  # noqa: E402
from src import quantum_lab_view as view  # noqa: E402  (it uses relative imports, so it is imported as part of the src package)

common.header("Quantum Lab", "Real circuits built from gates and run on a simulator, with the evidence for every run.")
st.warning("Every quantum result on this page is **Aer simulator, toy size**. It shows that the algorithm works; it is not "
           "evidence that RSA-1024 or RSA-2048 can be broken today.")

runs, metrics = view.load_all()
if not runs:
    st.info("No quantum runs recorded yet. Run `python -m src.q2_shor --n 15` or see docs/quantum_lab_week3.md.")
    st.stop()

st.subheader("Verification")
st.dataframe(pd.DataFrame(view.verification_rows()), hide_index=True)

st.subheader("Evidence table")
st.caption("One row per run. Every record names the backend, versions, seeds, counts and the code commit.")
st.dataframe(pd.DataFrame(view.evidence_rows(runs)), hide_index=True)

st.subheader("Counts and circuit of one run")
ids = [r["id"] for r in runs]
labels = {r["id"]: f"{r['experiment']}: {view.question(r)}" for r in runs}
chosen = st.selectbox("Run", ids, format_func=lambda i: labels[i], key="quantum_lab_run")
record = next(r for r in runs if r["id"] == chosen)
rows = view.histogram_rows(record)
if rows:
    frame = pd.DataFrame(rows).set_index("outcome")[["measured", "expected"]]
    st.bar_chart(frame)
    st.caption("Measured counts against the counts the theory expects. Only the most frequent outcomes are shown.")
with st.expander("Circuit description"):
    st.code(view.description_text(record), language="text")

curve = view.grover_curve_rows(runs)
if curve:
    st.subheader("Grover: success against iterations")
    st.line_chart(pd.DataFrame(curve).set_index("iterations")[["measured %", "theory %"]])
    st.caption(f"Secret {curve[0]['secret']}; the success follows sin^2((2k + 1) theta) and peaks at the optimal iteration count.")

st.subheader("Circuit metrics (Q4)")
if metrics:
    st.dataframe(pd.DataFrame(view.metrics_rows(metrics)), hide_index=True)
    st.caption("Measured on one compiled controlled modular multiplication. The last column is an ESTIMATE (2n rounds), not a measurement.")
else:
    st.info("Run `python -m src.q4_metrics` to measure the circuit metrics.")

st.subheader("Limits")
st.markdown("""
- Toy sizes only: N up to 35 for Shor, an 8-bit key for Grover. Real sizes are covered by published estimates, labelled as estimates.
- The success of each run follows from its raw counts: the evidence gate recomputes it.
- The simulator gives no information about running time on a real quantum computer.
""")
