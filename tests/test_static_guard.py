"""Plan v3 rule 8: the circuit builders must not contain a classical shortcut. Also tests that the guard has teeth."""
from pathlib import Path

import pytest

from src.static_guard import scan_files, scan_source

ROOT = Path(__file__).resolve().parents[1]
BUILDERS = ["src/q1_circuit.py", "src/q2_arith.py", "src/gatelist.py", "src/q2_circuit.py"]      # add new circuit builders here


def test_the_circuit_builders_are_clean():
    assert scan_files([ROOT / path for path in BUILDERS]) == []


def test_the_guard_does_catch_the_classical_helper_module():
    """src/shor_core.py holds classical_order, gcd and Fraction: a builder must never look like that."""
    assert len(scan_files([ROOT / "src/shor_core.py"])) >= 3


def test_a_missing_builder_file_is_reported():
    assert scan_files([ROOT / "src/does_not_exist.py"])[0].endswith("file not found")


@pytest.mark.parametrize("snippet", [
    "import sympy",
    "from sympy import n_order",
    "from sympy.ntheory import factorint",
    "from .shor_core import classical_order",
    "from src import shor_core",
    "import src.shor_core",
])
def test_forbidden_imports_are_caught(snippet):
    assert scan_source(snippet) != []


@pytest.mark.parametrize("snippet", [
    "r = n_order(a, N)",
    "f = sympy.factorint(N)",
    "r = classical_order(a, N)",
    "p = math.gcd(x - 1, N)",
    "from math import gcd\nq = gcd(a, N)",
    "phase = Fraction(y, 2 ** t)",
    "d = phase.limit_denominator(N)",
    "f = factors_from_period(r, a, N)",
])
def test_forbidden_helpers_are_caught(snippet):
    assert scan_source(snippet) != []


@pytest.mark.parametrize("snippet", [
    "for r in range(1, N):\n    if pow(a, r, N) == 1:\n        break",
    "if 1 == pow(a, r, N):\n    pass",
    "while pow(a, r, N) != 1:\n    r += 1",
])
def test_a_period_search_is_caught(snippet):
    assert any("period search" in problem for problem in scan_source(snippet))


@pytest.mark.parametrize("snippet", [
    "m = pow(a, 2 ** k, N)",
    "inverse = pow(a, -1, N)",
    "constant = (a * pow(2, i, N)) % N",
    "if m == 1:\n    return None",
    "import math\nangle = math.pi / 2",
])
def test_the_constants_the_algorithm_is_given_are_allowed(snippet):
    assert scan_source(snippet) == []


def test_problem_messages_name_the_file_and_line():
    problems = scan_source("x = 1\ny = n_order(2, 5)", "builder.py")
    assert problems == ["builder.py:2: n_order is a order-finding helper"]


def test_a_shortcut_added_to_a_real_builder_would_be_caught():
    source = (ROOT / "src/q2_arith.py").read_text(encoding="utf-8")
    assert scan_source(source) == []
    assert scan_source(source + "\nperiod = classical_order(7, 15)\n") != []
