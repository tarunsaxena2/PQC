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
