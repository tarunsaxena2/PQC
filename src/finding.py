"""
finding.py - the frozen Finding contract (Solo plan, Day 2).

Every detector (regex, Python AST, Java, JS) returns plain dicts. finalize()
makes sure each dict carries ALL contract fields, so later stages (risk,
patches, exports, website) never have to guess which keys exist.
"""
import os

# The 12 fields every finding carries. Do not rename without a schema bump.
REQUIRED_FIELDS = (
    "project", "file", "line", "language", "primitive", "pattern_id",
    "usage_purpose", "confidence", "key_size", "key_size_source",
    "snippet", "flags",
)

# Allowed values of key_size_source (how the size was obtained).
KEY_SIZE_SOURCES = ("literal", "resolved_constant", "inferred", "unknown")


def key_size_source_from_basis(key_size, size_basis):
    """Map the free-text size_basis note onto one of KEY_SIZE_SOURCES."""
    if key_size is None:
        return "unknown"
    basis = (size_basis or "").lower()
    if basis.startswith(("literal", "keyword")):
        return "literal"
    if basis.startswith("resolved"):
        return "resolved_constant"
    return "inferred"


def finalize(finding, project="", language="unknown"):
    """Fill every missing contract field with a safe default (in place)."""
    finding.setdefault("project", project)
    finding.setdefault("language", language)
    finding.setdefault("usage_purpose", "unknown")
    finding.setdefault("flags", [])
    finding.setdefault("wrapper", None)         # Day 13: set by callgraph.attach_callers
    finding.setdefault("callers", [])
    finding.setdefault("caller_count", 0)
    finding.setdefault("key_size", None)
    finding.setdefault(
        "key_size_source",
        key_size_source_from_basis(finding.get("key_size"), finding.get("size_basis")))
    return finding


def missing_fields(finding):
    """Names of contract fields absent from one finding (empty = complete)."""
    return [k for k in REQUIRED_FIELDS if k not in finding]


def default_project(root):
    """Project name for a scan root: the folder name (or the file's folder)."""
    root = os.path.abspath(root)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    return os.path.basename(base)
