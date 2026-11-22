"""Week 1, Day 1: the API contract and the engine adapter.

The adapter tests need only the engine. The API tests are skipped when FastAPI is not
installed (pip install -r requirements-backend.txt).
"""
import os

import pytest

from backend.engine_adapter import to_contract

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTRACT = ("file", "line", "algo", "risk", "hndl_flag", "rule_id")


# ---------- adapter (engine -> contract), no web framework needed ----------

def _raw(**kw):
    base = {"file": "a/b.py", "line": 3, "primitive": "RSA", "pattern_id": "RSA-GEN-PYCRYPTODOME",
            "confidence": "high", "key_size": 2048, "key_size_source": "literal",
            "usage_purpose": "encrypt", "flags": [], "snippet": "RSA.generate(2048)", "language": "python"}
    base.update(kw)
    return base


def test_adapter_has_every_contract_field():
    d = to_contract(_raw(), scan_id=7, finding_id=9)
    for field in CONTRACT:
        assert field in d
    assert d["scan_id"] == 7 and d["id"] == 9
    assert d["algo"] == "RSA" and d["rule_id"] == "RSA-GEN-PYCRYPTODOME"
    assert 0 <= d["risk"] <= 100


def test_hndl_flag_true_for_public_key_confidentiality():
    assert to_contract(_raw(usage_purpose="encrypt"))["hndl_flag"] is True


def test_hndl_flag_false_for_signature_and_hash():
    assert to_contract(_raw(primitive="ECC", usage_purpose="sign"))["hndl_flag"] is False
    assert to_contract(_raw(primitive="SHA", pattern_id="HASH-WEAK", usage_purpose="hash",
                            key_size=None, flags=["WEAK_HASH"]))["hndl_flag"] is False


def test_severity_matches_risk_band():
    d = to_contract(_raw())
    band = "Critical" if d["risk"] >= 80 else "High" if d["risk"] >= 60 else "Medium" if d["risk"] >= 35 else "Low"
    assert d["severity"] == band


def test_adapter_on_demo_repo():
    from src.scanner import scan
    res = scan(os.path.join(ROOT, "demo", "sample_repo"))
    assert res.findings
    for i, f in enumerate(res.findings, 1):
        d = to_contract(f, scan_id=1, finding_id=i)
        assert all(k in d for k in CONTRACT)


# ---------- API (needs fastapi + httpx) ----------

@pytest.fixture(scope="module")
def client():
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from backend.main import app
    return TestClient(app)


def test_docs_and_openapi_are_served(client):
    assert client.get("/docs").status_code == 200
    paths = client.get("/openapi.json").json()["paths"]
    for p in ("/auth/signup", "/auth/login", "/projects", "/projects/{project_id}/scans",
              "/scans/{scan_id}", "/scans/{scan_id}/findings", "/findings/{finding_id}"):
        assert p in paths


def test_finding_contract_is_frozen(client):
    from backend.schemas import FINDING_CONTRACT_FIELDS
    assert FINDING_CONTRACT_FIELDS == CONTRACT
    schema = client.get("/openapi.json").json()["components"]["schemas"]["Finding"]
    for field in CONTRACT:
        assert field in schema["properties"]
        assert field in schema["required"]


def test_mock_findings_match_schema_and_filter(client):
    body = client.get("/scans/1/findings").json()
    assert body["total"] == len(body["items"]) == 3
    for item in body["items"]:
        assert all(k in item for k in CONTRACT)
    high = client.get("/scans/1/findings", params={"severity": "High"}).json()
    assert high["total"] == 2 and all(i["severity"] == "High" for i in high["items"])
    java = client.get("/scans/1/findings", params={"file": "java"}).json()
    assert java["total"] == 1


def test_unknown_ids_return_404(client):
    assert client.get("/scans/999").status_code == 404
    assert client.get("/findings/999").status_code == 404


def test_bad_signup_is_rejected(client):
    assert client.post("/auth/signup", json={"email": "nope", "password": "short"}).status_code == 422
