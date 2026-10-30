"""One-off: add the Risk Score page to streamlit_app.py (after the Risk Roadmap page).
Run from the repository root; do not commit this script."""
import pathlib

path = pathlib.Path("streamlit_app.py")
raw = path.read_bytes().decode("utf-8")
crlf = "\r\n" in raw
lines = raw.replace("\r\n", "\n").split("\n")
if any("page_risk_score.py" in line for line in lines):
    raise SystemExit("streamlit_app.py already has the Risk Score page; nothing to do")
hits = [i for i, line in enumerate(lines) if "page_roadmap.py" in line]
assert len(hits) == 1, "streamlit_app.py has changed: the Risk Roadmap page line was not found exactly once"
indent = lines[hits[0]][:len(lines[hits[0]]) - len(lines[hits[0]].lstrip())]
lines.insert(hits[0] + 1, indent + 'st.Page("src/pqcweb/page_risk_score.py", title="Risk Score (Phase 2)", icon="\U0001F4CA"),')
text = "\n".join(lines)
path.write_bytes((text.replace("\n", "\r\n") if crlf else text).encode("utf-8"))
print("streamlit_app.py: Risk Score page registered (line endings kept:", "CRLF" if crlf else "LF", ")")
