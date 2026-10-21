"""Shor's Demo & Qubit Calculator page."""
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from pqcweb import common, shor  # noqa: E402

common.header("Shor's Demo & Qubit Calculator",
              "How many logical qubits would it take, and what does Shor's algorithm look like at toy size?")
tab_calc, tab_demo = st.tabs(["Qubit calculator", "Shor's demo"])

with tab_calc:
    a = common.get_analysis()
    entries = shor.finding_sizes(a["mapped"]) if a else {}
    ss = st.session_state
    prefill = ss.pop("calc_prefill", None)            # set by "Open in the qubit calculator" on the Findings page
    if prefill in entries:
        ss["calc_source"], ss["calc_finding"] = "A finding from the scan", prefill
    source = st.radio("Key size from", ["Type a size", "A finding from the scan"] if entries else ["Type a size"],
                      horizontal=True, key="calc_source")
    primitive, assumed, found = "RSA", False, None
    if source == "A finding from the scan":
        label = st.selectbox("Finding", list(entries), key="calc_finding")
        chosen = entries[label]
        bits, primitive, assumed, found = chosen["bits"], chosen["primitive"], chosen["assumed"], chosen["finding"]
    else:
        bits = st.number_input("Modulus size in bits", min_value=8, max_value=16384, value=2048,
                               step=8, key="calc_bits")
    q = shor.qubits_for(primitive, bits)
    c1, c2 = st.columns(2)
    c1.metric("Key size" if primitive == "ECC" else "Modulus", "%d bits" % bits)
    c2.metric("Logical qubits (9n + 2⌈log₂ n⌉ + 10)" if primitive == "ECC" else "Logical qubits (2n + 3)",
              "{:,}".format(q))
    if found:
        st.caption("%s, line %s: %s %s. Recommended: %s" % (found["file"], found["line"], found["primitive"],
                                                          found.get("usage_purpose") or "", found["recommendation"]))
    if assumed:
        st.warning("The key size of this finding could not be read from the code, so a typical %d bits is assumed." % bits)
    st.table(pd.DataFrame([{"key": name, "logical qubits": "{:,}".format(shor.logical_qubits(b))}
                           for name, b in shor.COMMON_SIZES]).set_index("key"))
    st.caption("Logical qubits only. Physical qubits after error correction are far more. "
               "The 2n + 3 formula is the project's estimate (Beauregard 2003) and applies to RSA-style moduli "
               "(also used for DH and DSA as a proxy). For elliptic curves the estimate 9n + 2⌈log₂ n⌉ + 10 "
               "(Roetteler et al. 2017) is used, the same as in the risk score; check it against the paper before "
               "quoting it.")

with tab_demo:
    st.write("Shor's algorithm finds the period of a^x mod N, which reveals the factors of N. "
             "This runs on a **simulator** at toy sizes (N = 15 and 21). It does not break real keys.")
    saved = shor.load_saved()
    if saved:
        st.markdown("**Saved simulator runs**")
        st.dataframe(pd.DataFrame([{
            "N": c["N"], "factors": " x ".join(map(str, c["expected_factors"])), "shots": c["runs"],
            "successful": c["successes"], "success rate": "%.1f%%" % (100 * shor.success_rate(c)),
        } for c in saved]), width="stretch", hide_index=True)
    n = st.radio("Number to factor", [15, 21], horizontal=True, key="shor_n")
    shots = st.slider("Shots", 64, 2048, 256, step=64, key="shor_shots")
    if not shor.qiskit_available():
        st.info("Qiskit is not installed here, so live runs are unavailable. The saved runs above are real simulator results.")
    elif st.button("Run on the simulator", key="shor_run"):
        with st.spinner("Simulating..."):
            r = shor.run_demo(n, shots)
        rate = r["successes"] / r["shots"]
        c1, c2, c3 = st.columns(3)
        c1.metric("Shots", r["shots"])
        c2.metric("Gave the factors", r["successes"])
        c3.metric("Success rate", "%.1f%%" % (100 * rate))
        if r["factors"]:
            st.success("%d = %d x %d" % (n, r["factors"][0], r["factors"][1]))
        st.bar_chart(pd.Series(r["counts"], name="measurements").sort_index())
        st.caption("Each bar is one measured bit pattern. Only some patterns reveal the period; "
                   "the rest are unlucky and are retried, which is why the rate is below 100%.")
