"""Risk Roadmap page: what to migrate first."""
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from pqcweb import common  # noqa: E402
from pqcweb import analysis  # noqa: E402
from pqcweb.analysis import BAND_ORDER, PHASES, phase_counts  # noqa: E402

common.header("Risk Roadmap", "A phased order for migrating to post-quantum cryptography.")
params = common.risk_sidebar()
a = common.require_scan()
mapped = a["mapped"]
counts = phase_counts(mapped)

bands = analysis.band_counts(mapped)
for band, col in zip(BAND_ORDER, st.columns(4)):
    col.metric(band + " risk", bands[band])

cols = st.columns(4)
for p, col in zip(PHASES, cols):
    col.markdown('<div class="pqc-card pqc-p%d"><b>%d</b><br>%s</div>' % (p, counts[p], PHASES[p][0]),
                 unsafe_allow_html=True)
st.write("")
# The chart sorts labels alphabetically, so the phase number keeps the order.
st.bar_chart(pd.DataFrame({"findings": [counts[p] for p in PHASES]},
                          index=["%d  %s" % (p + 1, PHASES[p][0]) for p in PHASES]))

files = common.export_files(a, st.session_state.get("scan_label"))
common.download_button("Download the manager report (PDF)", files["report.pdf"], "pqc_report.pdf", "application/pdf",
                       "dl_report_pdf_roadmap", name="report.pdf")

st.subheader("Migrate first: the 10 highest risks")
top = sorted(mapped, key=lambda m: (-m["risk_score"], m["file"], m["line"]))[:10]
st.dataframe(pd.DataFrame([{
    "rank": i, "risk": m["risk_score"], "band": m["risk_band"], "file": m["file"], "line": m["line"],
    "primitive": m["primitive"], "purpose": m.get("usage_purpose"), "phase": PHASES[m["phase"]][0],
    "recommended": m["recommendation"],
} for i, m in enumerate(top, 1)]), width="stretch", hide_index=True)

st.subheader("Harvest now, decrypt later (Mosca)")
mo = analysis.mosca(params)
st.bar_chart(pd.DataFrame(
    {"Data shelf life (X)": [mo["shelf_life"], 0], "Migration time (Y)": [mo["migration"], 0],
     "Years until a quantum computer (Z)": [0, mo["crqc"]]},
    index=["Data must stay safe: X + Y", "Quantum computer arrives: Z"]), horizontal=True,
    x_label="years", y_label="")
(st.error if mo["at_risk"] else st.success)(
    ("X + Y = %g > Z = %g: " if mo["at_risk"] else "X + Y = %g <= Z = %g: ") % (mo["shelf_life"] + mo["migration"], mo["crqc"])
    + mo["text"])
st.caption("Mosca's inequality. Public-key encryption and key exchange carry this risk; signatures do not, because "
           "an old signature cannot be recorded and forged later. Change X, Y and Z in the sidebar.")

st.subheader("By roadmap phase")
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

st.caption("Phases are rule-based. Inside each phase findings are ranked by the composite 0-100 risk score, "
           "computed with the assumptions in the sidebar.")
