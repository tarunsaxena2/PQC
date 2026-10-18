"""Migration Patches page: recommendations now, generated patches later."""
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from pqcweb import common  # noqa: E402

common.header("Migration Patches", "What each finding should become.")
a = common.require_scan()
mapped = a["mapped"]

st.info("Automatic code patches with before / after diffs and equivalence tests are not built yet. "
        "This page shows the purpose-aware recommendation for every finding.")
st.dataframe(pd.DataFrame([{
    "file": m["file"], "line": m["line"], "language": m["language"], "current": m["primitive"],
    "purpose": m.get("usage_purpose"), "replaces": m["recommendation_detail"]["replaces_purpose"],
    "action": m["recommendation_detail"]["action"], "recommended replacement": m["recommendation"],
} for m in mapped]), width="stretch", hide_index=True)
st.caption("A signature is never given ML-KEM: signatures go to ML-DSA (or SLH-DSA), "
           "encryption and key exchange go to ML-KEM. When the purpose is unknown both are shown.")
