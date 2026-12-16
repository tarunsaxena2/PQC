"""
scan_options.py - which engine filters the web scan uses (Week 2, Day 1).

The engine's own defaults are unchanged (all existing results and tests stay valid). The web app switches both filters ON,
because a user wants real findings, not import lines and test fixtures. Set an environment variable to turn one off:

    PQC_SKIP_TEST_DIRS=0        also scan tests/, fixtures/, mocks/ ... folders
    PQC_SKIP_PYTHON_IMPORTS=0   also report Python lines that only import a module
    PQC_REFINE_PYTHON=0         also report the lookalike matches the false-positive audit proved wrong (Day 2)

Read at call time, so a change takes effect on the next scan without a restart code change.
"""
import os

from src.scanner import ScanOptions

_OFF = ("0", "false", "no", "off")


def _flag(name):
    return os.environ.get(name, "1").strip().lower() not in _OFF


def web_scan_options():
    return ScanOptions(skip_test_dirs=_flag("PQC_SKIP_TEST_DIRS"),
                       skip_python_imports=_flag("PQC_SKIP_PYTHON_IMPORTS"),
                       refine_python=_flag("PQC_REFINE_PYTHON"))
