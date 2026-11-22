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
from stego_analyzer import owner_mode, pipeline, report as rpt  # noqa: E402

INLINE_MAX = 6000

common.header("Stego Analyzer", "Upload a stego image made by the image or the video project. The analyzer finds the hiding method, "
              "identifies the cipher, scores the risk with the same engine as the Risk Score page and recommends a migration.")
st.caption("It understands only the formats of this project and says 'not recognised' for anything else. "
           "A result of 'nothing recognised' does not prove an image is clean.")

upload = st.file_uploader("Stego image (PNG, BMP or TIFF keep the hidden data; JPEG usually destroys it)", key="sa_file")
key_text = st.text_input("RSA public key as e,n (optional: gives the exact modulus size and lets Shor take N from it)", key="sa_key")
private_text = st.text_input("Owner mode (optional): YOUR OWN private key as d,n, to read your own RSA message back. It is used for this one analysis only "
                             "and is never stored or written into a report", type="password", key="sa_priv")
classical = st.checkbox("Also try an ordinary-computer (classical, not quantum) attack on a SMALL key: up to 64 bits, needs the public key above",
                        key="sa_classical")
shor = st.checkbox("Run the real Shor circuit on the Aer simulator when N is toy size (up to 35). Slow: about half a minute for N = 21", key="sa_shor")

if upload is None:
    st.info("Choose an image to analyse. A test set can be made with `python extras/make_analyzer_testset.py`.")
    st.stop()
try:
    public_key = pipeline.parse_public_key(key_text)
except ValueError as err:
    st.error(f"The public key could not be read: {err}")
    st.stop()

try:
    private_key = owner_mode.parse_private_key(private_text)
except ValueError as err:
    st.error(f"The private key could not be read: {err}")
    st.stop()

with st.spinner("Analysing... (the Shor circuit can take a while)" if shor else "Analysing..."):
    try:
        report = pipeline.analyze(upload, public_key, shor=shor, private_key=private_key, classical=classical)
    except ValueError as err:
        st.error(str(err))
        st.stop()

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
    right.success(f"{q['label']}: N = {q['factors'][0]} x {q['factors'][1]} from {q['attempts']} Shor run(s)"
                  + (f"; message recovered: {q['message']!r}" if q.get("message") is not None else ""))
elif q.get("status") in ("not_run", "failed"):
    right.info(q["label"])

kl = report.get("keyless")
if kl:
    if kl.get("message") is not None:
        box = right.success if kl["status"] == "recovered" else right.warning
        box(("Message read without the key" if kl["status"] == "recovered" else "Best guess without the key")
            + f": {kl['message']!r}. {kl['label']}.")
        top = kl["candidates"][0]
        right.caption(f"Key found by the search: n = {top['n']} = {top['p']} x {top['q']}, "
                      + (f"e = {top['e']}" if top["e_known"] else f"equivalent e = {top['e']}"))
        qc = kl.get("quantum_confirmation")
        if qc:
            (right.success if qc["confirmed"] else right.warning)(
                "Shor confirmation: " + ("confirmed" if qc["confirmed"] else f"not confirmed ({qc['state']})")
                + (f", factors {qc['factors'][0]} x {qc['factors'][1]}" if qc.get("factors") else ""))
    else:
        right.info(f"Key-free search: {kl['status']}. " + " ".join(kl.get("notes") or []))

k = report.get("classical") or {}
if k.get("status") == "broken":
    st.success(f"{k['label']}: n = {k['factors'][0]} x {k['factors'][1]} in {k['seconds']} s. The hidden message is:")
    st.code(k["message"], language=None)
    st.caption("Only the public key was used. This is why a key this small does not protect the message.")
elif k.get("status") in ("failed", "not_attempted"):
    st.info(f"Classical attack: {k['note']}")
cipher = report.get("cipher") or {}
if (not classical and cipher.get("kind") == "rsa_blocks" and cipher.get("modulus") and not cipher.get("key_matches") is False
        and cipher["modulus_bits"] <= 64 and cipher["modulus"] > 35):
    st.info(f"This RSA modulus is only {cipher['modulus_bits']} bits: an ordinary computer can factor it in a moment. "
            f"Tick the classical attack box above to recover the message from the public key alone.")

owner = report.get("owner")
if owner:
    if owner["status"] == "decrypted":
        st.success("Owner mode: your message, read with the private key you gave")
        st.code(owner["message"], language=None)
    else:
        st.error(f"Owner mode could not read the message: {owner['note']}")

if report.get("extracted"):
    x = report["extracted"]
    shown = x["text"][:INLINE_MAX]
    with st.expander(f"The hidden data as found ({x['bytes']} bytes, {x['kind']} text" + (", damaged" if x["damaged"] else "") + ")", expanded=True):
        st.text_area("Everything that was hidden in the image, exactly as extracted", value=shown, height=220, key="sa_hidden_text")
        if len(x["text"]) > INLINE_MAX or x["text_truncated"]:
            st.caption(f"Showing the first {len(shown)} of {x['bytes']} characters; the download holds "
                       + ("the first %d characters." % len(x["text"]) if x["text_truncated"] else "all of it."))
        if x.get("blocks_preview"):
            bp = x["blocks_preview"]
            st.caption(f"RSA ciphertext: {bp['count']} blocks of {bp['hex_width']} hex digits; the first {len(bp['first'])} are:")
            st.code("\n".join(bp["first"]), language=None)
        if report["cipher"]["kind"] in ("rsa_blocks", "mlkem_hybrid") and not (owner and owner["status"] == "decrypted"):
            st.caption("This is the ENCRYPTED text. The message is readable only with the private key (owner mode, above); "
                       "the analyzer recovers it on its own only for toy keys, with the Shor stage.")
        st.download_button("Download the hidden data (.txt)", x["text"].encode("utf-8"), "hidden_data.txt", "text/plain",
                           key="sa_hidden", on_click="ignore")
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
