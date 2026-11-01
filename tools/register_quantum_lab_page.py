"""One-off: add the Quantum Lab page to streamlit_app.py (after the Risk Score page). Run from the repository root; do not commit."""
import pathlib

path = pathlib.Path("streamlit_app.py")
raw = path.read_bytes().decode("utf-8")
crlf = "\r\n" in raw
lines = raw.replace("\r\n", "\n").split("\n")
if any("page_quantum_lab.py" in line for line in lines):
    raise SystemExit("streamlit_app.py already has the Quantum Lab page; nothing to do")
hits = [i for i, line in enumerate(lines) if "page_risk_score.py" in line]
assert len(hits) == 1, "streamlit_app.py: the Risk Score page line was not found exactly once (register the Risk Score page first)"
indent = lines[hits[0]][:len(lines[hits[0]]) - len(lines[hits[0]].lstrip())]
lines.insert(hits[0] + 1, indent + 'st.Page("src/pqcweb/page_quantum_lab.py", title="Quantum Lab", icon="\U0001F52C"),')
text = "\n".join(lines)
path.write_bytes((text.replace("\n", "\r\n") if crlf else text).encode("utf-8"))
print("streamlit_app.py: Quantum Lab page registered (line endings kept:", "CRLF" if crlf else "LF", ")")
