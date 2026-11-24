"""Week 2, Day 1: the two opt-in scan filters (src/finding_filters.py) - test folders and Python import lines.

Both filters are OFF in the engine's default ScanOptions, so every existing result is unchanged; the web app turns
them on (backend/scan_options.py). The regression tests at the end are built from the real findings in the
false-positive audit (data/labels/audit_python_fp.csv), so a fix is tied to the evidence that asked for it."""
import csv
import os
import re
import tempfile

import pytest

from src.finding_filters import is_test_dir, python_import_lines, without_import_findings
from src.scanner import ScanOptions, scan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "demo", "sample_repo")
ON = ScanOptions(skip_python_imports=True)
DIRS_ON = ScanOptions(skip_test_dirs=True)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def scan_code(tmp_path, code, opts=None, name="x.py"):
    write(str(tmp_path / name), code)
    return [(f["line"], f["pattern_id"]) for f in scan(str(tmp_path), opts).findings]


# ---------- the defaults do not change ----------

def test_both_filters_are_off_by_default():
    o = ScanOptions()
    assert o.skip_test_dirs is False and o.skip_python_imports is False


def test_default_scan_of_the_demo_still_reports_the_import_line():
    keys = {(f["file"], f["line"], f["pattern_id"]) for f in scan(DEMO).findings}
    assert ("auth/keys.py", 5, "RSA-IMPORT-PYCRYPTODOME") in keys


# ---------- python_import_lines ----------

def test_import_lines_plain_and_from():
    assert python_import_lines("import os\nfrom os import path\nx = 1\n") == {1, 2}


def test_import_lines_multi_line_parentheses_cover_every_line():
    text = "from a import (\n    b,\n    c,\n)\nx = 1\n"
    assert python_import_lines(text) == {1, 2, 3, 4}


def test_import_lines_inside_functions_and_try_blocks():
    text = "def f():\n    import os\ntry:\n    import rsa\nexcept ImportError:\n    rsa = None\n"
    assert python_import_lines(text) == {2, 4}


def test_a_line_that_also_does_something_is_not_an_import_line():
    assert python_import_lines("import os; key = make()\n") == set()
    assert python_import_lines("if True: import os\n") == set()


def test_text_that_only_looks_like_an_import_is_not_one():
    assert python_import_lines('"""\nfrom Crypto.PublicKey import RSA\n"""\nx = 1\n') == set()
    assert python_import_lines("s = 'import os'\n") == set()


def test_code_that_does_not_parse_still_gets_its_imports_found():
    text = "print 'python 2'\nfrom a import (\n    b,\n)\nimport c\nx = 1\n"
    assert python_import_lines(text) == {2, 3, 4, 5}


def test_without_import_findings_keeps_other_lines():
    findings = [{"line": 1}, {"line": 2}, {"line": 3}]
    assert without_import_findings(findings, "import a\nx = 1\n\n") == [{"line": 2}, {"line": 3}]


# ---------- each import rule ----------

IMPORT_RULES = [
    ("RSA-IMPORT-PYCRYPTODOME", "from Crypto.PublicKey import RSA\n"),
    ("RSA-IMPORT-PYTHON-RSA", "import rsa\n"),
    ("RSA-IMPORT-CRYPTOGRAPHY", "from cryptography.hazmat.primitives.asymmetric import rsa\n"),
    ("ECC-IMPORT", "from cryptography.hazmat.primitives.asymmetric import ec\n"),
    ("AES-IMPORT", "from Crypto.Cipher import AES\n"),
]


@pytest.mark.parametrize("rule,code", IMPORT_RULES, ids=[r for r, _ in IMPORT_RULES])
def test_an_import_only_file_has_no_finding_when_the_filter_is_on(tmp_path, rule, code):
    assert scan_code(tmp_path, code) == [(1, rule)]                 # off: the rule fires
    assert scan_code(tmp_path, code, ON) == []                      # on: nothing


def test_a_name_inside_a_multi_line_import_is_not_a_finding(tmp_path):
    code = ("from cryptography.hazmat.primitives.asymmetric.ed25519 import (\n"
            "    Ed25519PrivateKey,\n)\n")
    assert scan_code(tmp_path, code) == [(2, "ECC-EDDSA")]
    assert scan_code(tmp_path, code, ON) == []


def test_the_real_use_is_still_reported(tmp_path):
    code = "from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n"
    assert scan_code(tmp_path, code, ON) == [(2, "RSA-GEN-PYCRYPTODOME")]


def test_the_use_after_a_multi_line_import_is_still_reported(tmp_path):
    code = ("from cryptography.hazmat.primitives.asymmetric.ed25519 import (\n"
            "    Ed25519PrivateKey,\n)\nk = Ed25519PrivateKey.generate()\n")
    assert scan_code(tmp_path, code, ON) == [(4, "ECC-EDDSA")]


def test_an_import_and_a_call_on_one_line_keep_both_findings(tmp_path):
    code = "import os; from Crypto.PublicKey import RSA; key = RSA.generate(2048)\n"
    assert scan_code(tmp_path, code, ON) == scan_code(tmp_path, code)


def test_an_import_inside_a_function_is_dropped_the_call_stays(tmp_path):
    code = "def f():\n    from Crypto.PublicKey import RSA\n    return RSA.generate(2048)\n"
    assert scan_code(tmp_path, code, ON) == [(3, "RSA-GEN-PYCRYPTODOME")]


@pytest.mark.parametrize("code,expected", [
    ("print 'py2'\nfrom Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n", [(3, "RSA-GEN-PYCRYPTODOME")]),
    ("x = 1\n\x0c\nfrom Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n", [(5, "RSA-GEN-PYCRYPTODOME")]),
    ("from Crypto.PublicKey import RSA\r\nkey = RSA.generate(2048)\r\n", [(2, "RSA-GEN-PYCRYPTODOME")]),
], ids=["python2-file", "form-feed", "crlf"])
def test_odd_files_keep_the_right_line_numbers(tmp_path, code, expected):
    assert scan_code(tmp_path, code, ON) == expected


def test_the_python_filter_does_not_touch_java_or_javascript():
    off = scan(DEMO)
    on = scan(DEMO, ON)
    pick = lambda res: sorted((f["file"], f["line"], f["pattern_id"]) for f in res.findings if not f["file"].endswith(".py"))  # noqa: E731
    assert pick(off) == pick(on) and pick(off)
    assert len(off.findings) - len(on.findings) == 1                # only the import line in auth/keys.py


# ---------- test folders ----------

JS_EC = "const crypto = require('crypto');\nconst { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });\n"
PY_RSA = "from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n"


def _tree(tmp_path):
    write(str(tmp_path / "app" / "keys.py"), PY_RSA)
    write(str(tmp_path / "app" / "test_helpers.py"), PY_RSA)                 # a file NAME is not a folder
    write(str(tmp_path / "tests" / "test_keys.py"), PY_RSA)
    write(str(tmp_path / "Fixtures" / "sample.py"), PY_RSA)
    write(str(tmp_path / "mocks" / "mock_keys.py"), PY_RSA)
    write(str(tmp_path / "web" / "__tests__" / "keys.js"), JS_EC)
    write(str(tmp_path / "app" / "tests" / "nested.py"), PY_RSA)
    return {f["file"] for f in scan(str(tmp_path), ScanOptions()).findings}, \
           {f["file"] for f in scan(str(tmp_path), DIRS_ON).findings}


def test_test_folders_are_scanned_when_the_filter_is_off(tmp_path):
    off, _ = _tree(tmp_path)
    assert {"tests/test_keys.py", "Fixtures/sample.py", "mocks/mock_keys.py", "web/__tests__/keys.js",
            "app/tests/nested.py", "app/keys.py", "app/test_helpers.py"} <= off


def test_test_folders_are_skipped_when_the_filter_is_on(tmp_path):
    _, on = _tree(tmp_path)
    assert on == {"app/keys.py", "app/test_helpers.py"}              # any language, any depth, any case


def test_scanning_a_test_folder_directly_still_works(tmp_path):
    write(str(tmp_path / "tests" / "test_keys.py"), PY_RSA)
    found = scan(str(tmp_path / "tests"), DIRS_ON).findings
    assert [f["pattern_id"] for f in found] == ["RSA-IMPORT-PYCRYPTODOME", "RSA-GEN-PYCRYPTODOME"]


@pytest.mark.parametrize("name,expected", [("tests", True), ("Test", True), ("__tests__", True), ("fixtures", True),
                                           ("MOCKS", True), ("__mocks__", True), ("testdata", True),
                                           ("src", False), ("latest", False), ("contest", False), ("testing_tools", False)])
def test_is_test_dir(name, expected):
    assert is_test_dir(name) is expected


# ---------- regression tests built from the false-positive audit ----------

def _read(name):
    with open(os.path.join(ROOT, "data", "labels", name), encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _excerpt(context):
    """The code lines of a precision-sheet context, and the 1-based position of the flagged line."""
    lines, flagged = [], None
    for raw in context.split("\n"):
        m = re.match(r"^([> ])\s*\d+: ?(.*)$", raw)
        if m:
            lines.append(m.group(2))
            if m.group(1) == ">":
                flagged = len(lines)
    return lines, flagged


def _fires_on_flagged_line(context, opts):
    lines, flagged = _excerpt(context)
    with tempfile.TemporaryDirectory() as d:
        write(os.path.join(d, "x.py"), "\n".join(lines) + "\n")
        return [f["pattern_id"] for f in scan(d, opts).findings if f["line"] == flagged]


def test_every_import_only_finding_in_the_audit_is_gone_when_the_filter_is_on():
    sheet = {r["id"]: r for r in _read("precision_python.csv")}
    rows = [a for a in _read("audit_python_fp.csv") if a["category"] == "import-only"]
    assert len(rows) == 4
    for a in rows:
        context = sheet[a["sample_id"]]["context"]
        assert a["rule_id"] in _fires_on_flagged_line(context, None), a["sample_id"]      # it was a real false positive
        assert _fires_on_flagged_line(context, ON) == [], a["sample_id"]                  # and the filter removes it


def test_the_filter_never_removes_a_finding_the_sheet_judged_real():
    """Every finding labelled yes in the sample that the scanner still reports must still be reported."""
    kept = 0
    for r in _read("precision_python.csv"):
        if r["is_real_crypto"] != "yes":
            continue
        before = _fires_on_flagged_line(r["context"], None)
        if before:
            assert _fires_on_flagged_line(r["context"], ON) == before, r["id"]
            kept += 1
    assert kept >= 10
