"""Findings page: filter, sort and inspect every finding."""
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from pqcweb import common  # noqa: E402
from pqcweb.analysis import FLAG_HELP, PHASES  # noqa: E402

common.header("Findings", "Every cryptographic use the scanner found, with its quantum threat.")
a = common.require_scan()
mapped = a["mapped"]
if not mapped:
    st.info("The scan found no cryptography.")
    st.stop()

df = pd.DataFrame([{
    "file": m["file"], "line": m["line"], "language": m["language"], "primitive": m["primitive"],
    "key_size": m.get("key_size"), "size_source": m.get("key_size_source"),
    "purpose": m.get("usage_purpose"), "flags": ", ".join(m.get("flags") or []),
    "quantum": m.get("quantum_algorithm"), "impact": m.get("impact"),
    "phase": PHASES[m["phase"]][0], "confidence": m.get("confidence"),
    "wrapper": m.get("wrapper"), "caller_files": m.get("caller_count", 0),
} for m in mapped])

c1, c2, c3, c4 = st.columns(4)
langs = c1.multiselect("Language", sorted(df["language"].dropna().unique()))
prims = c2.multiselect("Primitive", sorted(df["primitive"].dropna().unique()))
confs = c3.multiselect("Confidence", sorted(df["confidence"].dropna().unique()))
all_flags = sorted({f for m in mapped for f in (m.get("flags") or [])})
flags = c4.multiselect("Flag", all_flags)
text = st.text_input("Search file or snippet", key="findings_search")

mask = pd.Series(True, index=df.index)
if langs:
    mask &= df["language"].isin(langs)
if prims:
    mask &= df["primitive"].isin(prims)
if confs:
    mask &= df["confidence"].isin(confs)
if flags:
    mask &= df["flags"].apply(lambda s: any(f in s.split(", ") for f in flags))
if text:
    snippets = pd.Series([m.get("snippet", "") for m in mapped], index=df.index)
    mask &= df["file"].str.contains(text, case=False, regex=False) | snippets.str.contains(text, case=False, regex=False)
view = df[mask]
st.caption("%d of %d findings" % (len(view), len(df)))
st.dataframe(view, width="stretch", hide_index=True)

st.subheader("Inspect a finding")
options = {"%s:%s  %s" % (mapped[i]["file"], mapped[i]["line"], mapped[i]["primitive"]): i for i in view.index}
if not options:
    st.info("No finding matches the filters.")
    st.stop()
pick = st.selectbox("Finding", list(options), key="finding_pick")
m = mapped[options[pick]]
left, right = st.columns(2)
with left:
    st.markdown("**What the scanner saw**")
    st.code(m.get("snippet") or "", language=m.get("language") if m.get("language") in ("python", "java", "javascript", "typescript") else None)
    st.write("Detector pattern: `%s` (confidence: %s)" % (m["pattern_id"], m.get("confidence")))
    st.write(m.get("description") or "")
    st.write("Key size: **%s** (source: %s%s)" % (
        m.get("key_size") if m.get("key_size") is not None else "unknown", m.get("key_size_source"),
        ", " + m["size_basis"] if m.get("size_basis") else ""))
    for f in m.get("flags") or []:
        st.warning("%s: %s" % (f, FLAG_HELP.get(f, "flagged by an edge-case rule")))
with right:
    st.markdown("**Quantum threat and migration**")
    st.write("Algorithm: **%s**, impact: **%s**" % (m.get("quantum_algorithm"), m.get("impact")))
    st.write(m.get("mapper_note") or "")
    st.write("Roadmap phase: **%s**, %s" % (PHASES[m["phase"]][0], m["phase_reason"]))
    st.success("Recommended: " + m["recommendation"])
    detail = m.get("recommendation_detail")
    if detail:
        with st.expander("Why this recommendation (%s)" % detail["action"]):
            st.write(detail["rationale"])
            st.caption("Standard: " + detail["standard"])
            for alt in detail["alternatives"]:
                st.write("- " + alt)
    if m.get("wrapper"):
        st.write("Inside function **%s**, called from **%d file(s)**." % (m["wrapper"], m.get("caller_count", 0)))
    elif m.get("caller_count"):
        st.write("Module-level code, imported by **%d file(s)**." % m["caller_count"])
    if m.get("callers"):
        st.dataframe(pd.DataFrame(m["callers"]), width="stretch", hide_index=True)
