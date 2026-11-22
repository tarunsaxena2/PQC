"""
mock_data.py - fixed example data for Day 1. The frontend builds against these
responses; the routers swap them for real database rows on Days 2-5.
"""
from datetime import datetime, timezone

NOW = datetime(2026, 11, 23, 9, 0, 0, tzinfo=timezone.utc)

PROJECT = {"id": 1, "name": "demo_sample_repo", "created_at": NOW}

SCAN = {"id": 1, "project_id": 1, "status": "done", "progress": 100, "error": None,
        "created_at": NOW, "total_findings": 3, "risk_score": 74.6}

FINDINGS = [
    {"id": 1, "scan_id": 1, "file": "auth/keys.py", "line": 12, "algo": "RSA", "risk": 74.6,
     "hndl_flag": True, "rule_id": "RSA-GEN-PYCRYPTODOME", "severity": "High", "language": "python",
     "usage_purpose": "keygen", "confidence": "high", "key_size": 2048,
     "key_size_source": "literal", "flags": [], "snippet": "key = RSA.generate(2048)"},
    {"id": 2, "scan_id": 1, "file": "auth/keys.py", "line": 16, "algo": "SHA", "risk": 70.0,
     "hndl_flag": False, "rule_id": "HASH-WEAK", "severity": "High", "language": "python",
     "usage_purpose": "hash", "confidence": "high", "key_size": None,
     "key_size_source": "unknown", "flags": ["WEAK_HASH"], "snippet": "hashlib.sha1(data)"},
    {"id": 3, "scan_id": 1, "file": "service/TokenService.java", "line": 17, "algo": "ECC", "risk": 41.8,
     "hndl_flag": False, "rule_id": "JAVA-SIGNATURE-ECDSA", "severity": "Medium", "language": "java",
     "usage_purpose": "sign", "confidence": "high", "key_size": None,
     "key_size_source": "unknown", "flags": [], "snippet": 'Signature.getInstance("SHA256withECDSA")'},
]

FINDING_DETAIL = {
    **FINDINGS[0],
    "chain": [
        {"kind": "source", "file": "auth/keys.py", "line": 12, "note": "RSA key pair is generated here"},
        {"kind": "sink", "file": "auth/keys.py", "line": 14, "note": "key is used to encrypt a session secret"},
    ],
    "context": {"start_line": 10, "highlight_line": 12,
                "lines": ["from Crypto.PublicKey import RSA", "", "key = RSA.generate(2048)",
                          "pub = key.publickey()", "# used for session encryption"]},
    "recommendation": "ML-KEM-768 (FIPS 203) for key exchange, AES-256-GCM for the data",
}
