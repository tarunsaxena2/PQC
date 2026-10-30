"""static_guard.py - plan v3 rule 8: circuit builders must not hide a classical shortcut.

scan_source() / scan_files() read the SOURCE of a circuit-builder module and report:
    - imports of sympy, or of src.shor_core (the module with order finding, factoring and theory helpers)
    - imports or uses of cipher helpers that know a key (encrypt, solutions, make_instance): the Grover oracle is built from gates
    - uses of order-finding, factoring or primality helpers (factorint, n_order, classical_order, gcd, ...)
    - continued-fraction post-processing (Fraction, limit_denominator): that belongs after the measurement
    - a period search: a comparison of pow(...) with 1, the way "find r with a^r = 1" is written

pow(a, x, N) itself is allowed: the algorithm is given the oracle, and Beauregard's circuit needs the constants
a^(2^k) mod N and a^-1 mod N.

A static test only catches the obvious shortcuts. Rule 6 (change-the-question tests), rule 9 (truth tables) and a
second reviewer cover the rest. Pass any new builder module (Grover, the analyzer's quantum stage) to scan_files().
"""
from __future__ import annotations

import ast
from pathlib import Path

FORBIDDEN_IMPORTS = {"sympy", "shor_core"}
FORBIDDEN_NAMES = {
    "factorint": "factoring helper", "n_order": "order-finding helper", "primefactors": "factoring helper",
    "isprime": "primality helper", "totient": "number-theory shortcut", "classical_order": "order-finding helper",
    "factors_from_period": "post-processing (belongs after the measurement)",
    "factors_from_bitstring": "post-processing (belongs after the measurement)",
    "theory_distribution": "theory curve (belongs in the tests)", "theory_success_rate": "theory curve (belongs in the tests)",
    "gcd": "factoring step (belongs in post-processing)", "lcm": "number-theory shortcut",
    "Fraction": "continued fractions (post-processing)", "limit_denominator": "continued fractions (post-processing)",
    "encrypt": "forward encryption with a known key (the oracle is built from the cipher gates)",
    "solutions": "result of a key search", "make_instance": "test-instance maker (it knows the secret key)",
    "theory_success": "theory curve (belongs in the tests)", "optimal_iterations": "theory (belongs in the runner)",
    "secret": "the oracle must not know a key", "secret_key": "the oracle must not know a key",
}


def _is_pow_call(node) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "pow"


def _is_one(node) -> bool:
    return isinstance(node, ast.Constant) and node.value == 1


def scan_source(source: str, filename: str = "<source>") -> list:
    """Return a list of 'file:line: message' for every shortcut found (empty list = clean)."""
    problems = []
    for node in ast.walk(ast.parse(source, filename)):
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Import):
            for alias in node.names:
                if FORBIDDEN_IMPORTS & set(alias.name.split(".")):
                    problems.append(f"{filename}:{line}: forbidden import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            names = set((node.module or "").split(".")) | {alias.name for alias in node.names}
            if FORBIDDEN_IMPORTS & names:
                problems.append(f"{filename}:{line}: forbidden import from {node.module or '.'}")
            for alias in node.names:
                if alias.name in FORBIDDEN_NAMES:
                    problems.append(f"{filename}:{line}: imports {alias.name}, a {FORBIDDEN_NAMES[alias.name]}")
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
            problems.append(f"{filename}:{line}: {node.id} is a {FORBIDDEN_NAMES[node.id]}")
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_NAMES:
            problems.append(f"{filename}:{line}: {node.attr} is a {FORBIDDEN_NAMES[node.attr]}")
        elif isinstance(node, ast.Compare):
            operands = [node.left, *node.comparators]
            if any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops) and any(_is_pow_call(o) for o in operands) \
                    and any(_is_one(o) for o in operands):
                problems.append(f"{filename}:{line}: comparing pow(...) with 1 looks like a period search")
    return problems


def scan_files(paths) -> list:
    """Scan several files; a missing file is itself a problem (a builder must not escape the guard by moving)."""
    problems = []
    for path in map(Path, paths):
        if not path.is_file():
            problems.append(f"{path}: file not found")
            continue
        problems += scan_source(path.read_text(encoding="utf-8"), str(path))
    return problems
