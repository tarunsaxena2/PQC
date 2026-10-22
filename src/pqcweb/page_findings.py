"""Findings page: filter, sort and inspect every finding."""
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from pqcweb import common  # noqa: E402
import exports  # noqa: E402
import llm_triage  # noqa: E402
from pqcweb import analysis, shor  # noqa: E402
from pqcweb.analysis import BAND_ORDER, FLAG_HELP, PHASES  # noqa: E402

common.header("Findings", "Every cryptographic use the scanner found, ranked by risk. Change the assumptions in "
                         "the sidebar and the ranking updates.")
common.risk_sidebar()
a = common.require_scan()
mapped = a["mapped"]
if not mapped:
    st.info("The scan found no cryptography.")
    st.stop()

# ---- optional AI second opinion (off by default, advisory only) --------------------------------------------------
client = common.llm_client()
doubtful = llm_triage.candidates(mapped)
with st.expander("AI second opinion on doubtful findings (optional, off by default)"):
    st.markdown("For findings the scanner is **not sure** about (medium or low confidence), a Claude model can say "
                "whether the line is really cryptography and what it is used for. It is **advisory**: it never changes "
                "a finding, a score, a recommendation or a patch, and it can be wrong.")
    st.warning("Pressing the button sends the flagged line and the lines around it (secrets such as private keys and "
               "tokens are cut out first) to the Claude API of Anthropic. Do not use it for confidential code.")
    agree = st.checkbox("I understand that code is sent to the Claude API", key="triage_consent")
    st.caption("%d doubtful finding(s) would be sent (at most %d per run)." % (len(doubtful), llm_triage.MAX_FINDINGS))
    if client is None:
        st.info("No API key found. Add ANTHROPIC_API_KEY to .streamlit/secrets.toml (see secrets.toml.example) or set "
                "it in the environment, then restart the app.")
    if st.button("Ask the AI about %d finding(s)" % len(doubtful), key="run_triage",
                 disabled=not (agree and client is not None and doubtful)):
        bar, update = common.progress_bar("Asking...")
        try:
            answers = llm_triage.triage_findings(mapped, client, cache=common.triage_cache(),
                                                 progress=lambda i, n, f: update(i / n, "Asked about %d of %d" % (i, n)))
        finally:
            bar.empty()
        st.session_state["triage"] = {"label": st.session_state.get("scan_label"), "model": client.model,
                                      "results": answers}
    triage = st.session_state.get("triage")
    if triage:
        answered = list(triage["results"].values())
        ok = [r for r in answered if r.status == "ok"]
        st.caption("AI-assisted, advisory. Model %s. %d answered (%d from the cache), %d without an answer."
                   % (triage["model"], len(ok), sum(1 for r in ok if r.cached), len(answered) - len(ok)))
        problems = sorted({r.error for r in answered if r.status != "ok" and r.error})
        for problem in problems[:3]:
            st.caption("No answer: " + problem)
    hide_ai = st.checkbox("Hide findings the AI judged not to be cryptography (a view, nothing is deleted)",
                          key="triage_hide", disabled=not triage)
triage_results = (triage or {}).get("results", {}) if triage else {}

rank = {i: r for r, i in enumerate(sorted(range(len(mapped)), key=lambda i: -mapped[i]["risk_score"]), 1)}
df = pd.DataFrame([{
    "rank": rank[i], "risk": m["risk_score"], "band": m["risk_band"],
    "file": m["file"], "line": m["line"], "language": m["language"], "primitive": m["primitive"],
    "key_size": m.get("key_size"), "size_source": m.get("key_size_source"),
    "purpose": m.get("usage_purpose"), "flags": ", ".join(m.get("flags") or []),
    "quantum": m.get("quantum_algorithm"), "impact": m.get("impact"),
    "phase": PHASES[m["phase"]][0], "confidence": m.get("confidence"),
    "wrapper": m.get("wrapper"), "caller_files": m.get("caller_count", 0),
    **({"AI view (advisory)": llm_triage.view_of(triage_results.get(llm_triage.finding_key(m)))} if triage_results else {}),
} for i, m in enumerate(mapped)])

c1, c2, c3, c4, c5 = st.columns(5)
langs = c1.multiselect("Language", sorted(df["language"].dropna().unique()))
prims = c2.multiselect("Primitive", sorted(df["primitive"].dropna().unique()))
confs = c3.multiselect("Confidence", sorted(df["confidence"].dropna().unique()))
all_flags = sorted({f for m in mapped for f in (m.get("flags") or [])})
flags = c4.multiselect("Flag", all_flags)
bands = c5.multiselect("Risk band", [b for b in BAND_ORDER if b in set(df["band"])])
t1, t2 = st.columns([3, 2])
text = t1.text_input("Search file or snippet", key="findings_search")
SORTS = {"Risk, highest first": (["risk", "file", "line"], [False, True, True]),
         "Risk, lowest first": (["risk", "file", "line"], [True, True, True]),
         "File and line": (["file", "line"], [True, True]),
         "Primitive": (["primitive", "risk"], [True, False])}
sort_by = t2.selectbox("Sort by", list(SORTS), key="findings_sort")

mask = pd.Series(True, index=df.index)
if langs:
    mask &= df["language"].isin(langs)
if prims:
    mask &= df["primitive"].isin(prims)
if confs:
    mask &= df["confidence"].isin(confs)
if bands:
    mask &= df["band"].isin(bands)
if flags:
    mask &= df["flags"].apply(lambda s: any(f in s.split(", ") for f in flags))
if triage_results and hide_ai:
    mask &= df["AI view (advisory)"] != "likely not crypto"
if text:
    snippets = pd.Series([m.get("snippet", "") for m in mapped], index=df.index)
    mask &= df["file"].str.contains(text, case=False, regex=False) | snippets.str.contains(text, case=False, regex=False)
columns, ascending = SORTS[sort_by]
view = df[mask].sort_values(columns, ascending=ascending, kind="stable")
st.caption("%d of %d findings, sorted by: %s" % (len(view), len(df), sort_by.lower()))
st.dataframe(view, width="stretch", hide_index=True)
_rows = view.astype(object).where(view.notna(), None).to_dict("records")
st.download_button("Download these rows (CSV)", exports.as_download(exports.rows_csv(_rows, list(view.columns))),
                   "pqc_findings_view.csv", "text/csv", key="dl_view_csv", on_click="ignore")

st.subheader("Inspect a finding")
options = {"%s  %s  %s:%s  %s" % (mapped[i]["risk_score"], mapped[i]["risk_band"], mapped[i]["file"],
                                  mapped[i]["line"], mapped[i]["primitive"]): i for i in view.index}
if not options:
    st.info("No finding matches the filters.")
    st.stop()
pick = st.selectbox("Finding", list(options), key="finding_pick")
m = mapped[options[pick]]
lang = m.get("language") if m.get("language") in ("python", "java", "javascript", "typescript") else None

s1, s2, s3 = st.columns(3)
s1.metric("Risk score", m["risk_score"])
s2.metric("Band", m["risk_band"])
s3.metric("Rank", "%d of %d" % (rank[options[pick]], len(mapped)))

left, right = st.columns(2)
with left:
    st.markdown("**Where it is** (`%s`, line %s)" % (m["file"], m["line"]))
    st.code(analysis.format_context(m), language=None if m.get("context") else lang)
    st.markdown("**Why it was reported**")
    st.write("Detector pattern `%s`, confidence: %s." % (m["pattern_id"], m.get("confidence")))
    if m.get("description"):
        st.write(m["description"])
    ai = triage_results.get(llm_triage.finding_key(m))
    if ai is not None and ai.status == "ok":
        v = ai.verdict
        st.info("AI-assisted, advisory: " + ("this looks like real cryptography." if v.is_real_crypto
                                              else "this looks like a false alarm, not cryptography."))
        st.text(v.reason)
        if v.is_real_crypto and v.purpose not in (None, "unknown") and v.purpose != m.get("usage_purpose"):
            st.caption("The AI reads the purpose as %s; the scanner said %s. The recommendation on this page uses the "
                       "scanner's purpose." % (v.purpose, m.get("usage_purpose") or "unknown"))
    elif ai is not None:
        st.caption("AI: no answer for this finding (%s)." % (ai.error or "unknown reason"))
    st.write("Key size: **%s** (source: %s%s)" % (
        m.get("key_size") if m.get("key_size") is not None else "unknown", m.get("key_size_source"),
        ", " + m["size_basis"] if m.get("size_basis") else ""))
    if m.get("flags"):
        st.markdown("**Why it is flagged**")
    for f in m.get("flags") or []:
        st.warning("%s: %s" % (f, FLAG_HELP.get(f, "flagged by an edge-case rule")))
    st.markdown("**How the score adds up**")
    rows = analysis.score_breakdown(m)
    if rows:
        st.dataframe(pd.DataFrame(rows).rename(columns={"term": "term", "meaning": "what it measures"}),
                     width="stretch", hide_index=True)
    for note in m.get("risk_notes") or []:
        st.caption(note)
    if m.get("risk_assumed_size"):
        st.caption("The key size is unknown, so a typical size was assumed for the score.")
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
    calc_label = shor.finding_label(m)
    if calc_label and st.button("Open in the qubit calculator", key="to_calc"):
        st.session_state["calc_prefill"] = calc_label
        st.switch_page("src/pqcweb/page_shor.py")
    if m.get("wrapper"):
        st.write("Inside function **%s**, called from **%d file(s)**." % (m["wrapper"], m.get("caller_count", 0)))
    elif m.get("caller_count"):
        st.write("Module-level code, imported by **%d file(s)**." % m["caller_count"])
    if m.get("callers"):
        st.dataframe(pd.DataFrame(m["callers"]), width="stretch", hide_index=True)
