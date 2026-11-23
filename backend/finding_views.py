"""
finding_views.py - turns a stored finding row into the API shape. No web framework in here.

The row holds the frozen contract fields plus the optional extras (backend/models.py FindingRow).
The recommendation is not stored: it comes from the engine's quantum mapper when a finding is opened,
so it always matches the engine's current text.
"""
import json

from src.quantum_mapper import map_finding


def to_finding(row):
    """FindingRow -> dict that fits schemas.Finding."""
    return {
        "id": row.id, "scan_id": row.scan_id,
        "file": row.file, "line": row.line, "algo": row.algo, "risk": row.risk,
        "hndl_flag": bool(row.hndl_flag), "rule_id": row.rule_id, "severity": row.severity,
        "language": row.language, "usage_purpose": row.usage_purpose, "confidence": row.confidence,
        "key_size": row.key_size, "key_size_source": row.key_size_source,
        "flags": json.loads(row.flags or "[]"), "snippet": row.snippet,
    }


def recommendation(row):
    """The engine's replacement advice for this finding, e.g. 'ML-KEM (...), ML-DSA (...)'."""
    mapped = map_finding({
        "file": row.file, "line": row.line, "primitive": row.algo, "pattern_id": row.rule_id,
        "usage_purpose": row.usage_purpose, "key_size": row.key_size, "key_size_source": row.key_size_source,
        "confidence": row.confidence, "language": row.language, "flags": json.loads(row.flags or "[]"),
        "snippet": row.snippet or "",
    })
    return mapped.get("pqc_replacement")


def like_escape(text):
    """Make user text safe inside a SQL LIKE pattern (so '%' and '_' mean themselves)."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
