"""
finding_filters.py - rules that remove findings which are not real uses of cryptography (Week 2).

Two filters, both OFF in the engine's default ScanOptions so every existing result stays the same; the web app
turns them on (backend/scan_options.py):

  is_test_dir(name)               tests/, fixtures/, mocks/ ... are not the project's own code
  without_import_findings(...)    a Python line that only imports a module is not a use of it

They come from the false-positive audit of the Python precision sample (docs/python_fp_audit.md): 4 of the 20
audited findings were import lines only.
"""
import ast
import re

# Folder names (compared in lower case) that hold tests and test data, not the project's own code.
TEST_DIRS = frozenset({"tests", "test", "__tests__", "fixtures", "mocks", "__mocks__", "testdata"})


def is_test_dir(name):
    """True for a folder name such as 'tests' or 'Fixtures'."""
    return name.lower() in TEST_DIRS


_IMPORT_START = re.compile(r"^(?:from\s+[\w.]+\s+import\b|import\s+[\w.]+)")


def _import_lines_by_text(text):
    """Fallback for code that does not parse (Python 2, a half file): find import statements line by line,
    including the continuation lines of `from x import (` ... `)` and of a trailing backslash."""
    lines, in_import, depth = set(), False, 0
    for number, raw in enumerate(text.split("\n"), 1):
        code = raw.split("#", 1)[0].strip()
        if in_import:
            lines.add(number)
            depth += code.count("(") - code.count(")")
            if depth <= 0 and not code.endswith("\\"):
                in_import = False
        elif _IMPORT_START.match(code) and ";" not in code:
            lines.add(number)
            depth = code.count("(") - code.count(")")
            in_import = depth > 0 or code.endswith("\\")
    return lines


def python_import_lines(text):
    """1-based numbers of the lines that belong to an import statement and hold no other statement.

    A line like `import os; key = RSA.generate(2048)` is NOT included, because it also does something."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return _import_lines_by_text(text)
    imports, others = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            imports.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
        elif isinstance(node, ast.stmt):
            others.add(node.lineno)
    return imports - others


def without_import_findings(findings, text):
    """The findings of one Python file, minus those that sit on an import statement.
    `text` must be the same text the findings were found in, so the line numbers agree."""
    lines = python_import_lines(text)
    return [f for f in findings if f["line"] not in lines]


# ---------------------------------------------------------------------------------------------------------------
# Week 2, Day 2: rule-level fixes for the wrong findings in docs/python_fp_audit.md.
#
# Comments, docstrings and prose strings are already ignored by the Python detector (src/py_mask.py), and the
# audit found none of those, so there is nothing to add for them (tests/test_python_refine.py pins that down).
# What the audit did find are rules that match a line which is not a use of that primitive:
#
#   type check      isinstance(key, Ed25519PrivateKey)        -> not a key use                        (A05, A06)
#   pow lookalike   op.pow(2, 94), pow(n, (p+1)//4, p)        -> not RSA                              (A09, A10, A18)
#   pow, other      pow(f, x, P) in a key exchange file       -> relabelled DH                        (A07)
#   pow, curve      pow(x, 3, p) in an elliptic-curve file    -> dropped (curve maths, not a key use) (A08)
#   libsodium       crypto_kx_keypair / crypto_sign_*keypair  -> relabelled ECC (X25519 / Ed25519)    (A11-A13)
#   inverse helper  `def inverse_mod(...)`, curve point maths -> dropped                              (A14, A15)
#   65537           readline(65537)                           -> dropped unless RSA words are nearby  (A16, A17)
#   found by the second sample (docs/python_precision_v2.md):
#   def line        `def getPrime(...)`                       -> dropped (PY2-015)
#   post-quantum    mldsa_keypair(...) matched as RSA         -> dropped (PY2-029)
#
# Opt-in (ScanOptions.refine_python) so the engine's default results stay unchanged. The two reference-only hash rows
# (A19, A20) are kept on purpose: passing hashlib.sha256 around is still a use of SHA-256 that must be checked.
# ---------------------------------------------------------------------------------------------------------------
_RSA_WORDS = re.compile(r"\b(?:rsa|modulus|exponent|public_exponent|private|public|priv|pub|encrypt|decrypt|crt|"
                        r"totient|phi|ciphertext|plaintext|keygen|keypair|signature)\b", re.I)
_DH_WORDS = re.compile(r"kex|diffie|\bdh\b|\bdhe\b|group\d+|dhparam", re.I)
_CURVE_WORDS = re.compile(r"ecdsa|elliptic|ellipticcurve|\bcurve\b|\bpoint\b|\bec_", re.I)
# pow(c, d, n) / pow(m, e, n): an exponent that is named like an RSA exponent is a crypto signal on its own
_RSA_EXPONENT_ARG = re.compile(r"(?<![\w.])pow\s*\(\s*[\w.]+\s*,\s*(?:self\.)?(?:d|e|dp|dq|d_p|d_q|priv\w*|pub\w*|\w+_d|\w+_e|exp\w*)\s*,", re.I)
_ISINSTANCE = re.compile(r"\bisinstance\s*\(|\bissubclass\s*\(")
_METHOD_POW = re.compile(r"\.\s*pow\s*\(")
_BARE_POW = re.compile(r"(?<![\w.])pow\s*\(")
_DEF_LINE = re.compile(r"^\s*(?:async\s+)?def\s")
_SODIUM_KX = re.compile(r"crypto_kx_(?:seed_)?keypair|crypto_scalarmult|crypto_box_(?:seed_)?keypair")
_POST_QUANTUM = re.compile(r"ml_?dsa|ml_?kem|kyber|dilithium|sphincs|slh_?dsa|falcon", re.I)
_SODIUM_SIGN = re.compile(r"crypto_sign_(?:seed_)?keypair")
# Library-specific rules only make sense in Python files (a wrong-language match elsewhere is dropped).
_PYTHON_ONLY_SUFFIXES = ("PYCRYPTODOME", "PYTHON-RSA", "HASHLIB", "HASHLIB-NEW")


def _window(lines, line, radius=2):
    low, high = max(0, line - 1 - radius), min(len(lines), line + radius)
    return "\n".join(lines[low:high])


def refine_python_findings(findings, text, path=""):
    """Drop or relabel the findings of one Python file that the audit proved wrong. Returns a new list."""
    lines = text.split("\n")
    kept = []
    for f in findings:
        rule, number = f.get("pattern_id", ""), f.get("line", 0)
        if not (1 <= number <= len(lines)):
            kept.append(f)
            continue
        line = lines[number - 1]
        near = _window(lines, number)
        if _ISINSTANCE.search(line) and rule.startswith(("ECC-", "RSA-", "DSA-", "DH-")):
            continue
        if rule == "RSA-MODEXP":
            if _METHOD_POW.search(line) and not _BARE_POW.search(line):
                continue
            if _DH_WORDS.search(path) or _DH_WORDS.search(near):
                f = dict(f, primitive="DH", pattern_id="DH-MODEXP")
            elif _RSA_WORDS.search(near) or _RSA_EXPONENT_ARG.search(line):
                pass
            else:
                continue
        elif rule.startswith("RSA-MANUAL-"):
            # a `def getPrime(...)` / `def inverse_mod(...)` line defines a helper; it does not use one (second sample, PY2-015)
            if _DEF_LINE.match(line) or (rule == "RSA-MANUAL-INVFUNC" and (_CURVE_WORDS.search(path) or _CURVE_WORDS.search(near))):
                continue
        elif rule == "RSA-PUBLIC-EXP":
            if not _RSA_WORDS.search(near):
                continue
        elif rule == "RSA-WRAPPER-CALL":
            if _POST_QUANTUM.search(line):      # mldsa_keypair(...) is ML-DSA, a post-quantum scheme, not RSA (PY2-029)
                continue
            if _SODIUM_KX.search(line):
                f = dict(f, primitive="ECC", pattern_id="ECC-ECDH")
            elif _SODIUM_SIGN.search(line):
                f = dict(f, primitive="ECC", pattern_id="ECC-EDDSA")
        kept.append(f)
    return kept


def library_rule_in_wrong_language(finding, path):
    """True for a Python-library rule (PyCryptodome, python-rsa, hashlib) reported in a file that is not Python."""
    rule = finding.get("pattern_id", "")
    return rule.endswith(_PYTHON_ONLY_SUFFIXES) and not path.lower().endswith(".py")
