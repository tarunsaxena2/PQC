"""
engine_adapter.py - turns one engine finding into the API contract (dict form).

The backend calls the engine; the frontend never does. This is the one place that
knows both vocabularies:

    engine                       API contract
    primitive                    algo
    pattern_id                   rule_id
    risk_score (src/risk.py)     risk
    risk components H > 0        hndl_flag
    risk_band                    severity

Kept free of pydantic so it can be tested on its own. Finding(**d) validates it.
"""
from src.quantum_mapper import map_finding
from src.risk import RiskParams, score_finding


def to_contract(raw, scan_id=0, finding_id=0, params=None):
    """raw: a finding dict from src.scanner. Returns a dict that fits schemas.Finding."""
    params = params or RiskParams()
    mapped = map_finding(raw)
    scored = score_finding(mapped, params)
    return {
        "id": finding_id,
        "scan_id": scan_id,
        "file": raw["file"],
        "line": int(raw["line"]),
        "algo": raw.get("primitive") or "unknown",
        "risk": scored["score"],
        "hndl_flag": scored["components"]["H"] > 0,
        "rule_id": raw.get("pattern_id") or "unknown",
        "severity": scored["band"],
        "language": raw.get("language"),
        "usage_purpose": raw.get("usage_purpose"),
        "confidence": raw.get("confidence"),
        "key_size": raw.get("key_size"),
        "key_size_source": raw.get("key_size_source"),
        "flags": list(raw.get("flags") or []),
        "snippet": (raw.get("snippet") or "")[:200] or None,
    }
