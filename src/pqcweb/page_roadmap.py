"""Risk Roadmap page: what to migrate first."""
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from pqcweb import common  # noqa: E402
from pqcweb.analysis import PHASES, phase_counts  # noqa: E402

common.header("Risk Roadmap", "A phased order for migrating to post-quantum cryptography.")
a = common.require_scan()
mapped = a["mapped"]
counts = phase_counts(mapped)

cols = st.columns(4)
for p, col in zip(PHASES, cols):
    col.markdown('<div class="pqc-card pqc-p%d"><b>%d</b><br>%s</div>' % (p, counts[p], PHASES[p][0]),
                 unsafe_allow_html=True)
st.write("")
# The chart sorts labels alphabetically, so the phase number keeps the order.
st.bar_chart(pd.DataFrame({"findings": [counts[p] for p in PHASES]},
                          index=["%d  %s" % (p + 1, PHASES[p][0]) for p in PHASES]))

for p in PHASES:
    group = sorted((m for m in mapped if m["phase"] == p), key=lambda m: -m["risk_score"])
    with st.expander("%s (%d): %s" % (PHASES[p][0], len(group), PHASES[p][1]), expanded=(p == 0 and bool(group))):
        if not group:
            st.write("Nothing in this phase.")
            continue
        st.dataframe(pd.DataFrame([{
            "risk": m["risk_score"], "band": m["risk_band"],
            "file": m["file"], "line": m["line"], "primitive": m["primitive"],
            "callers": m.get("caller_count", 0),
            "why": m["phase_reason"], "recommended": m["recommendation"],
        } for m in group]), width="stretch", hide_index=True)

st.caption("Phases are rule-based. Inside each phase findings are ranked by the composite 0-100 risk score "
           "(default assumptions; the sensitivity and shelf-life sliders arrive with the Findings page).")
