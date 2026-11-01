"""One-off: three small edits to files that already exist in the repository.
  1. src/q2_shor.py          run_q2() accepts context="stego_analyzer" and stores it in the record's problem
  2. src/evidence_gate.py    the analyzer's quantum stage is scanned by the static guard inside the gate
  3. tests/test_static_guard.py   the same file is in the guard's builder list
Run from the repository root; do not commit this script. Safe to run twice (it stops if an edit is already there)."""
import pathlib

EDITS = {
    "src/q2_shor.py": [
        ("           now: datetime | None = None):\n    \"\"\"Run the iterative Shor circuit on Aer.",
         "           now: datetime | None = None, context: str | None = None):\n    \"\"\"Run the iterative Shor circuit on Aer."),
        ('{"kind": "shor_iterative", "N": n_mod, "a": a, "n_count": n_count}, run, info, result,',
         '{"kind": "shor_iterative", "N": n_mod, "a": a, "n_count": n_count, **({"context": context} if context else {})},\n                         run, info, result,'),
    ],
    "src/evidence_gate.py": [('"src/q3_circuit.py"]', '"src/q3_circuit.py", "stego_analyzer/quantum_stage.py"]')],
    "tests/test_static_guard.py": [('"src/q3_circuit.py"]', '"src/q3_circuit.py", "stego_analyzer/quantum_stage.py"]')],
}
for name, edits in EDITS.items():
    path = pathlib.Path(name)
    raw = path.read_bytes().decode("utf-8")
    crlf = "\r\n" in raw
    text = raw.replace("\r\n", "\n")
    if all(new in text for _, new in edits):
        print(f"{name}: already patched")
        continue
    for old, new in edits:
        assert text.count(old) == 1, f"{name} has changed; this text was not found exactly once:\n{old}"
        text = text.replace(old, new)
    path.write_bytes((text.replace("\n", "\r\n") if crlf else text).encode("utf-8"))
    print(f"{name}: patched (line endings kept: {'CRLF' if crlf else 'LF'})")
