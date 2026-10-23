"""Pipeline Simulation page (part of streamlit_app.py navigation)

One page, six stages, same order as the project pipeline:
  1 Ingest & AST parse -> 2 Detect -> 3 Quantum map -> 4 Risk score -> 5 Recommend & patch -> 6 Report (CBOM)
"""
import os
import sys
import time

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from pqcweb import common, analysis, shor  # noqa: E402
from pqcweb.analysis import BAND_ORDER, PHASES, phase_counts  # noqa: E402
import scan_service as svc  # noqa: E402
import patch_export as px  # noqa: E402
import patcher  # noqa: E402
from ingest import IngestError  # noqa: E402

STAGES = [
    ("1", "Ingest & AST", "parse source files"),
    ("2", "Detect", "find RSA / ECC / DH / DSA"),
    ("3", "Quantum map", "Shor or Grover threat"),
    ("4", "Risk score", "rank 0-100 + Mosca"),
    ("5", "Recommend & patch", "ML-KEM / ML-DSA diff"),
    ("6", "Report", "CBOM + exports"),
]
VERIFY_LIMIT = 12          # patches verified automatically during a run; the rest on demand
STEP_PAUSE = 0.35          # seconds between stages so the flow is visible

FLOW_CSS = """
<style>
.flow{display:flex;gap:6px;align-items:stretch;margin:6px 0 16px 0}
.stg{flex:1;border-radius:12px;padding:10px 12px;border:1px solid #d9deef;background:#f4f5fa;color:#667}
.stg b{display:block;font-size:.95rem}.stg small{opacity:.85}
.stg .n{display:inline-block;width:22px;height:22px;line-height:22px;text-align:center;border-radius:50%;
 background:#cfd4e6;color:#fff;font-size:.8rem;margin-bottom:4px}
.stg.run{background:#e8f0ff;border-color:#2979ff;color:#123;animation:pulse 1s infinite}
.stg.run .n{background:#2979ff}
.stg.done{background:#e8f7ec;border-color:#43a047;color:#143}
.stg.done .n{background:#43a047}
.arr{align-self:center;color:#99a;font-weight:700}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(41,121,255,.45)}100%{box-shadow:0 0 0 10px rgba(41,121,255,0)}}
</style>
"""


def flow_html(done, running=None):
    parts = []
    for i, (n, title, sub) in enumerate(STAGES):
        cls = "run" if running == i else ("done" if i < done else "")
        mark = "✓" if cls == "done" else n
        parts.append('<div class="stg %s"><span class="n">%s</span><b>%s</b><small>%s</small></div>'
                     % (cls, mark, title, sub))
        if i < len(STAGES) - 1:
            parts.append('<div class="arr">➜</div>')
    return FLOW_CSS + '<div class="flow">%s</div>' % "".join(parts)


def short(text, n=90):
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[:n - 1] + "…"


# ----------------------------------------------------------------------------------------------
# page top
# ----------------------------------------------------------------------------------------------
common.header("PQC Migration Advisor", "Pipeline simulation: source code goes in, a risk-ranked post-quantum "
                                       "migration plan comes out.")
params = common.risk_sidebar()
ss = st.session_state
ss.setdefault("pipe_done", 0)

source = st.radio("Input", ["Demo repo", "GitHub URL", "Upload zip"], horizontal=True, key="pipe_source")
gh_url, upload = "", None
if source == "GitHub URL":
    gh_url = st.text_input("Public GitHub repository", placeholder="https://github.com/owner/repo", key="pipe_gh")
elif source == "Upload zip":
    upload = st.file_uploader("Zip of a repository (max 50 MB)", type=["zip"], key="pipe_zip")
st.caption("Code is only read as text, never run. Limits: 50 MB, 20,000 files, files over 1 MB skipped, "
           "one scan stops after 60 seconds.")

can_run = (source == "Demo repo") or (source == "GitHub URL" and gh_url.strip()) or (source == "Upload zip" and upload)
run = st.button("▶ Run pipeline", type="primary", disabled=not can_run, key="pipe_run")
tracker = st.empty()


def set_stage(done, running=None):
    tracker.markdown(flow_html(done, running), unsafe_allow_html=True)


# ----------------------------------------------------------------------------------------------
# the simulation: real modules, one stage at a time
# ----------------------------------------------------------------------------------------------
if run:
    ss["pipe_done"] = 0
    ss["pipe_log"] = []
    log = ss["pipe_log"]
    try:
        # stage 1-2: ingest, parse, detect (scan() does both in one pass)
        set_stage(0, 0)
        t0 = time.time()
        if source == "Demo repo":
            result, label = svc.scan_folder(common.DEMO_DIR), "demo repo"
        elif source == "GitHub URL":
            result, label, _cached = common.github_scan(gh_url)
        else:
            result, label = common.cached_scan_zip(upload.getvalue()), upload.name
        log.append("Ingest: %d files parsed in %.1fs" % (result.files_scanned, time.time() - t0))
        time.sleep(STEP_PAUSE)
        set_stage(1, 1)
        log.append("Detect: %d findings" % len(result.findings))
        time.sleep(STEP_PAUSE)

        # stage 3-4: map to Shor / Grover, then risk score (analyse() does mapping, scoring and the CBOM)
        set_stage(2, 2)
        common.store_scan(result, label)
        a = common.get_analysis()
        log.append("Map: %d findings mapped to a quantum threat" % len(a["mapped"]))
        time.sleep(STEP_PAUSE)
        set_stage(3, 3)
        bands = analysis.band_counts(a["mapped"])
        log.append("Risk: %d Critical, %d High" % (bands["Critical"], bands["High"]))
        time.sleep(STEP_PAUSE)

        # stage 5: patches were generated during the scan, now check them
        set_stage(4, 4)
        patches = list(getattr(result, "patches", None) or [])
        sources = getattr(result, "sources", None) or {}
        todo = [p for p in patches if p.status == "generated"][:VERIFY_LIMIT]
        if todo:
            px.verify_all(todo, sources)
        log.append("Patch: %d patches, %d checked" % (sum(1 for p in patches if p.status == "generated"),
                                                      sum(1 for p in todo if px.is_verified(p))))
        time.sleep(STEP_PAUSE)

        # stage 6: report
        set_stage(5, 5)
        common.export_files(a, label)
        time.sleep(STEP_PAUSE)
        ss["pipe_done"] = len(STAGES)
    except IngestError as e:
        ss["pipe_done"] = 0
        st.error("Pipeline stopped at the input stage: " + str(e))

set_stage(ss["pipe_done"])

a = common.get_analysis()
result = ss.get("scan_result")
if a is None or result is None or ss["pipe_done"] < len(STAGES):
    st.info("Pick an input and press **Run pipeline**. The demo repo needs nothing else.")
    st.stop()

mapped = a["mapped"]
st.success("Pipeline finished for **%s**: %s" % (ss.get("scan_label", ""), " | ".join(ss.get("pipe_log", []))))

tabs = st.tabs(["1 Ingest", "2 Detect", "3 Quantum map", "4 Risk", "5 Patch", "6 Report"])

# ---------------------------------------------------------------------------- 1 ingest
with tabs[0]:
    s = svc.summarize(result)
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Files parsed", s["files_scanned"])
    c2.metric("Files skipped", s["files_skipped"])
    c3.metric("Scan time (s)", s["seconds"])
    c4.metric("Languages with findings", len(s["by_language"]))
    for msg in s["errors"]:
        st.warning(msg)
    if s["timed_out"]:
        st.warning("The scan hit the time limit: the results are partial.")
    if s["by_language"]:
        st.bar_chart(pd.Series(s["by_language"], name="findings"))
    st.caption("Python is parsed with the AST (regex only if a file does not parse). Java and JavaScript / TypeScript "
               "are matched on JCA / Node crypto / WebCrypto calls.")

# ---------------------------------------------------------------------------- 2 detect
with tabs[1]:
    s = svc.summarize(result)
    if not result.findings:
        st.info("No cryptographic findings in the scanned files.")
    else:
        df = pd.DataFrame(svc.findings_rows(result.findings))
        prims = st.multiselect("Primitive", sorted(df["primitive"].dropna().unique()), key="det_prim")
        if prims:
            df = df[df["primitive"].isin(prims)]
        st.dataframe(df, width="stretch", hide_index=True)
        c1, c2 = st.columns(2)
        c1.bar_chart(pd.Series(s["by_primitive"], name="findings"))
        c2.metric("Unknown key size", s["unknown_size"])
        st.caption("A key size that cannot be read from the code is shown as unknown, never guessed.")

# ---------------------------------------------------------------------------- 3 quantum map
with tabs[2]:
    if not mapped:
        st.info("Nothing to map.")
    else:
        algo = pd.Series([m.get("quantum_algorithm") or "UNKNOWN" for m in mapped]).value_counts()
        c1, c2 = st.columns([1, 2])
        c1.markdown("**Quantum algorithm that threatens the finding**")
        c1.dataframe(algo.rename("findings"), width="stretch")
        entries = shor.finding_sizes(mapped)
        if entries:
            seen, rows = set(), []
            for lab, e in entries.items():
                key = (e["primitive"], e["bits"])
                if key in seen:
                    continue
                seen.add(key)
                rows.append({"primitive": e["primitive"], "key bits": e["bits"],
                             "logical qubits to break": "{:,}".format(shor.qubits_for(e["primitive"], e["bits"])),
                             "size": "assumed" if e["assumed"] else "read from code"})
            c2.markdown("**Qubits needed (Shor)**")
            c2.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
        st.caption("Logical qubits only (RSA/DH/DSA: 2n+3, ECC: 9n+2⌈log₂n⌉+10). Physical qubits after error "
                   "correction are far higher. Grover only halves the security bits of AES and hashes.")
        with st.expander("Shor's algorithm on a simulator (toy sizes N = 15, 21)"):
            saved = shor.load_saved()
            if saved:
                st.dataframe(pd.DataFrame([{
                    "N": c["N"], "factors": " x ".join(map(str, c["expected_factors"])), "shots": c["runs"],
                    "success rate": "%.1f%%" % (100 * shor.success_rate(c))} for c in saved]),
                    width="stretch", hide_index=True)
            n = st.radio("Number to factor", [15, 21], horizontal=True, key="shor_n")
            shots = st.slider("Shots", 64, 2048, 256, step=64, key="shor_shots")
            if not shor.qiskit_available():
                st.info("Qiskit is not installed here: the saved runs above are real simulator results.")
            elif st.button("Run on the simulator", key="shor_run"):
                with st.spinner("Simulating..."):
                    r = shor.run_demo(n, shots)
                if r["factors"]:
                    st.success("%d = %d x %d  (success rate %.1f%%)" % (n, r["factors"][0], r["factors"][1],
                                                                       100 * r["successes"] / r["shots"]))
                st.bar_chart(pd.Series(r["counts"], name="measurements").sort_index())

# ---------------------------------------------------------------------------- 4 risk
with tabs[3]:
    common.risk_caption()
    bands = analysis.band_counts(mapped)
    for band, col in zip(BAND_ORDER, st.columns(4)):
        col.metric(band, bands[band])
    counts = phase_counts(mapped)
    st.bar_chart(pd.DataFrame({"findings": [counts[p] for p in PHASES]},
                              index=["%d  %s" % (p + 1, PHASES[p][0]) for p in PHASES]))
    st.markdown("**Migrate first: top 10**")
    top = sorted(mapped, key=lambda m: (-m["risk_score"], m["file"], m["line"]))[:10]
    st.dataframe(pd.DataFrame([{
        "risk": m["risk_score"], "band": m["risk_band"], "file": m["file"], "line": m["line"],
        "primitive": m["primitive"], "purpose": m.get("usage_purpose"), "phase": PHASES[m["phase"]][0],
        "why": m["phase_reason"]} for m in top]), width="stretch", hide_index=True)
    mo = analysis.mosca(params)
    (st.error if mo["at_risk"] else st.success)(
        ("X + Y = %g > Z = %g: " if mo["at_risk"] else "X + Y = %g <= Z = %g: ")
        % (mo["shelf_life"] + mo["migration"], mo["crqc"]) + mo["text"])
    if top:
        pick = st.selectbox("How is this score made?", ["%s:%s  %s" % (m["file"], m["line"], m["primitive"]) for m in top],
                            key="risk_pick")
        m = top[["%s:%s  %s" % (x["file"], x["line"], x["primitive"]) for x in top].index(pick)]
        rows = analysis.score_breakdown(m)
        if rows:
            st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
    st.caption("Mosca: data shelf life X + migration time Y versus years until a quantum computer Z. Change the "
               "assumptions in the sidebar and everything is rescored.")

# ---------------------------------------------------------------------------- 5 patch
with tabs[4]:
    patches = list(getattr(result, "patches", None) or [])
    sources = getattr(result, "sources", None) or {}
    by_id = {p.finding_id: p for p in patches}
    generated = [p for p in patches if p.status == "generated"]
    c1, c2, c3 = st.columns(3)
    c1.metric("Findings", len(mapped))
    c2.metric("Patches ready", len(generated))
    c3.metric("Checked", sum(1 for p in generated if px.is_verified(p)))
    if generated and st.button("Verify all patches", key="verify_all"):
        bar, update = common.progress_bar("Verifying...")
        try:
            px.verify_all(patches, sources, progress=lambda i, n, p: update(i / n, "Checked %d of %d" % (i, n)))
        finally:
            bar.empty()
        st.rerun()
    if not mapped:
        st.info("Nothing to patch.")
    else:
        rows = []
        for m in mapped:
            p = by_id.get(patcher.finding_id(m))
            rows.append({"file": m["file"], "line": m["line"], "current": m["primitive"],
                         "purpose": m.get("usage_purpose"), "replacement": m["recommendation"],
                         "patch": "diff ready" if p and p.status == "generated" else "none",
                         "checked": px.badge(p) if p else "-"})
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
        opts = [i for i, m in enumerate(mapped) if by_id.get(patcher.finding_id(m))
                and by_id[patcher.finding_id(m)].status == "generated"]
        if opts:
            pick = st.selectbox("Inspect a patch", opts, key="patch_pick",
                                format_func=lambda i: "%s:%s  %s %s" % (mapped[i]["file"], mapped[i]["line"],
                                                                      mapped[i]["primitive"],
                                                                      mapped[i].get("usage_purpose") or ""))
            m = mapped[pick]
            p = by_id[patcher.finding_id(m)]
            lang = m.get("language") if m.get("language") in ("python", "java", "javascript", "typescript") else None
            label = px.badge(p)
            (st.success if px.is_verified(p) else st.warning)("Checked: " + label)
            left, right = st.columns(2)
            left.markdown("**Before** (`%s`, line %s)" % (p.file, p.edit_line or p.line))
            left.code(p.before or "", language=lang)
            right.markdown("**After**")
            right.code(p.after or "", language=lang)
            with st.expander("Full diff"):
                st.code(p.diff or "(no diff)", language="diff")
            if p.deps:
                st.markdown("**Install:** `" + " ".join(p.deps) + "`")
            for note in p.notes:
                st.write("- " + note)
            if st.button("Verify this patch", key="verify_one"):
                with st.spinner("Checking..."):
                    px.verify_one(p, sources)
                st.rerun()
            sig = (id(result), tuple(px.badge(q) for q in patches))
            if ss.get("_bundle_sig") != sig:
                ss["_bundle_sig"] = sig
                ss["_bundle"] = px.bundle_zip(patches, sources)
            st.download_button("Download all patches (.zip)", ss["_bundle"], file_name="pqc_patches.zip",
                               mime="application/zip", key="dl_bundle")
    st.caption("Patches are text only and never applied to your repository. Python patches are executed in a "
               "round-trip test; Java and JavaScript are syntax-checked unless the JDK / Node tools are installed. "
               "Review every change before merging.")

# ---------------------------------------------------------------------------- 6 report
with tabs[5]:
    cb = a["cbom"]
    entries = cb.get("entries", [])
    c1, c2 = st.columns(2)
    c1.metric("CBOM entries", len(entries))
    c2.metric("Findings covered", cb.get("finding_count", len(mapped)))
    if entries:
        st.dataframe(pd.DataFrame([{
            "id": e["id"], "primitive": e["primitive"], "key_size_bits": e["key_size_bits"],
            "quantum": e["quantum_risk"]["algorithm"], "padding": e["padding_risk"]["status"],
            "recommended": e["recommended_pqc"]["algorithm"], "locations": len(e["files"])} for e in entries]),
            width="stretch", hide_index=True)
    files = common.export_files(a, ss.get("scan_label"))
    cols = st.columns(4)
    for col, (lab, name, mime, key) in zip(cols, [
            ("Manager report (PDF)", "report.pdf", "application/pdf", "dl_pdf"),
            ("Findings (CSV)", "findings.csv", "text/csv", "dl_fcsv"),
            ("CBOM (JSON)", "cbom.json", "application/json", "dl_cjson"),
            ("CycloneDX 1.6", "cbom.cdx.json", "application/vnd.cyclonedx+json", "dl_cdx")]):
        with col:
            common.download_button(lab, files[name], name, mime, key, name=name)
    st.caption("Limits: detection is pattern and syntax based, so obfuscated or run-time-chosen algorithms are "
               "missed. The risk score ranks findings under the sidebar assumptions; it is not a measure of "
               "exploitability.")
