"""Migration Patches page: the code change for each finding, and what was checked about it."""
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from pqcweb import common  # noqa: E402
import patch_export as px  # noqa: E402
import patcher  # noqa: E402

common.header("Migration Patches", "What each finding should become, with the code change where one can be made "
                                   "automatically. Nothing is applied to your repository.")
a = common.require_scan()
mapped = a["mapped"]
result = st.session_state.get("scan_result")
patches = list(getattr(result, "patches", None) or [])
sources = getattr(result, "sources", None) or {}
by_id = {p.finding_id: p for p in patches}


def patch_of(m):
    return by_id.get(patcher.finding_id(m))


def short(text, n=100):
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[:n - 1] + "…"


def tool_line():
    import java_check
    import js_check
    node = js_check.node_version()
    parts = ["Python patches are checked by running a round-trip test (encrypt/decrypt, sign/verify)."]
    if js_check.can_run_helpers():
        parts.append("JavaScript: executed (Node %d.%d with @noble/post-quantum)." % node)
    elif node:
        parts.append("JavaScript: syntax-checked only (run `npm install` and use Node 20.19+ / 22.12+ to execute).")
    else:
        parts.append("JavaScript: not checked here (Node.js not found).")
    if java_check.jdk_available():
        parts.append("Java: executed with the BouncyCastle jar." if java_check.find_bc_jar()
                     else "Java: syntax-checked only (no BouncyCastle jar).")
    else:
        parts.append("Java: not checked here (no JDK).")
    return " ".join(parts)


generated = [p for p in patches if p.status == "generated"]
if generated:
    top_left, top_right = st.columns([1, 4])
    if top_left.button("Verify all patches", key="verify_all"):
        bar, update = common.progress_bar("Verifying...")
        try:
            px.verify_all(patches, sources, progress=lambda i, n, p: update(i / n, "Checked %d of %d patches" % (i, n)))
        finally:
            bar.empty()
    top_right.caption(tool_line())

if patches:
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Findings", len(mapped))
    c2.metric("Patches ready", len(generated))
    c3.metric("No automatic patch", len(mapped) - len(generated))
    c4.metric("Checked", sum(1 for p in generated if px.is_verified(p)))
else:
    st.info("Code patches are made while the code is scanned, and none are stored for this analysis. Scan the code again "
            "from the Scan page to get them. The recommendations below always apply.")

rows = []
for m in mapped:
    row = {"file": m["file"], "line": m["line"], "language": m["language"], "current": m["primitive"],
           "purpose": m.get("usage_purpose"), "replaces": m["recommendation_detail"]["replaces_purpose"],
           "action": m["recommendation_detail"]["action"], "recommended replacement": m["recommendation"]}
    if patches:
        p = patch_of(m)
        row["patch"] = "diff ready" if p and p.status == "generated" else "none: " + short(p.notes[0] if p and p.notes else "no template", 70)
        row["checked"] = px.badge(p) if p else "No patch"
    rows.append(row)
st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
st.caption("A signature is never given ML-KEM: signatures go to ML-DSA (or SLH-DSA), encryption and key exchange go "
           "to ML-KEM. When the purpose is unknown both are shown.")

if not patches:
    st.stop()

st.subheader("Inspect a patch")
options = {}
for i, m in enumerate(mapped):
    p = patch_of(m)
    mark = "patch" if p and p.status == "generated" else "no patch"
    options["[%s]  %s:%s  %s %s" % (mark, m["file"], m["line"], m["primitive"], m.get("usage_purpose") or "")] = i
pick = st.selectbox("Finding", list(options), key="patch_pick")
m = mapped[options[pick]]
p = patch_of(m)
lang = m.get("language") if m.get("language") in ("python", "java", "javascript", "typescript") else None

if p is None or p.status != "generated":
    st.warning("No automatic patch for this finding. " + (" ".join(p.notes) if p and p.notes else "No template exists yet."))
    st.success("Recommended: " + m["recommendation"])
    detail = m.get("recommendation_detail")
    if detail:
        st.write(detail["rationale"])
        st.caption("Standard: " + detail["standard"])
        for alt in detail["alternatives"]:
            st.write("- " + alt)
    st.stop()

label = px.badge(p)
(st.success if px.is_verified(p) else st.error if label.startswith("Failed") else st.warning)("Checked: " + label)
tab_diff, tab_ba, tab_files, tab_notes, tab_check = st.tabs(
    ["Diff", "Before / after", "New files", "Dependencies and notes", "What was checked"])
safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in "%s_line%s" % (p.file, p.line))

with tab_diff:
    st.code(p.diff or "(no diff)", language="diff")
    st.download_button("Download this patch (.diff)", p.diff or "", file_name=safe + ".diff", mime="text/x-diff",
                       key="dl_patch_diff")
with tab_ba:
    st.caption("The lines this patch changes (imports it adds are not shown here, see the Diff tab).")
    left, right = st.columns(2)
    left.markdown("**Before** (`%s`, line %s)" % (p.file, p.edit_line or p.line))
    left.code(p.before or "", language=lang)
    right.markdown("**After**")
    right.code(p.after or "", language=lang)
with tab_files:
    if not p.added_files and not p.modified_files:
        st.write("This patch adds no files.")
    for rel, text in p.added_files.items():
        with st.expander("New file: " + rel):
            st.code(text, language=lang)
    for rel, text in p.modified_files.items():
        with st.expander("Edited build file: " + rel):
            st.code(text)
    st.download_button("Download this patch with its files (.zip)", px.patch_zip(p), file_name=safe + ".zip",
                       mime="application/zip", key="dl_patch_zip")
with tab_notes:
    if p.deps:
        st.markdown("**Install**")
        st.code("\n".join(p.deps), language=None)
    st.markdown("**To do by hand**")
    for note in p.notes:
        st.write("- " + note)
with tab_check:
    v = getattr(p, "verification", None)
    if not v:
        st.write("Not checked yet. Use **Verify all patches** above or the button below.")
    else:
        st.write("Result: **%s**" % label)
        shown = {"method": v.get("method"), "level": v.get("level", "executed" if p.verified else "-"),
                 "parses": v.get("syntax"), "changes only what it should": v.get("minimal_change"),
                 "round-trip test": v.get("case"), "round-trip passed": v.get("roundtrip")}
        st.dataframe(pd.DataFrame([{"check": k, "result": str(val)} for k, val in shown.items()]),
                     width="stretch", hide_index=True)
        if v.get("detail"):
            st.caption(short(v["detail"], 300))
    if st.button("Verify this patch", key="verify_one"):
        with st.spinner("Checking..."):
            px.verify_one(p, sources)
        st.rerun()
    st.caption("`Executed` means the template's round trip ran and passed (encrypt then decrypt gives the same data, a "
               "signature verifies and a changed message does not). `Syntax-verified` means the patched code and "
               "its helper only parse. Neither says that your whole application still works: run your tests.")

st.subheader("Download everything")
sig = (id(result), tuple(px.badge(q) for q in patches))
if st.session_state.get("_bundle_sig") != sig:
    st.session_state["_bundle_sig"] = sig
    st.session_state["_bundle"] = (px.bundle_zip(patches, sources), px.combined_diff(patches, sources)[0])
bundle, migration = st.session_state["_bundle"]
d1, d2 = st.columns(2)
d1.download_button("All patches (.zip)", bundle, file_name="pqc_patches.zip", mime="application/zip", key="dl_bundle")
d2.download_button("migration.patch only", migration, file_name="migration.patch", mime="text/x-diff",
                   key="dl_migration")
st.caption("The zip holds migration.patch (apply with `git apply`), the patched files, the new helper files, the "
           "dependencies and notes for every finding. Review every change before you merge it.")
