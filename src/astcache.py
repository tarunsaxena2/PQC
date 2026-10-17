"""astcache.py - parse each Python file once per scan, not once per analysis pass.

The AST detector, the size refinement and the hard-coded-key check each need the
syntax tree of the same file. parse() keeps the last few trees (keyed by the
text itself), so a file is parsed once while it is being scanned. Trees are
read-only; callers must not modify them.
"""
import ast
from functools import lru_cache


@lru_cache(maxsize=8)
def _parse(text):
    return ast.parse(text)


def parse(text):
    """ast.parse(text) with a small cache. Raises the same errors as ast.parse."""
    return _parse(text)
