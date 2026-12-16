"""Week 1, Day 5: findings endpoints from the database, and the Friday checkpoint (the whole flow once).

The expected values come from the engine itself: the demo repo is scanned directly and the API answers are
compared with that, so nothing here is a hand-copied number."""
import io
import os
import zipfile

import pytest

from backend.engine_adapter import to_contract
from backend.scan_options import web_scan_options
from src.scanner import scan as engine_scan
from tests.conftest import register

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "demo", "sample_repo")
CONTRACT = ("file", "line", "algo", "risk", "hndl_flag", "rule_id")


def zip_folder(path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for dirpath, _, names in os.walk(path):
            for name in sorted(names):
                full = os.path.join(dirpath, name)
                z.write(full, os.path.relpath(full, path).replace(os.sep, "/"))
    return buf.getvalue()


def expected_findings():
    """What the engine finds in the demo repo with the web filters on, in the API's shape."""
    return [to_contract(f) for f in engine_scan(DEMO, web_scan_options()).findings]


def key(item):
    return (item["file"], item["line"], item["rule_id"])


@pytest.fixture
def scan_id(api_client):
    """A finished scan of the demo repo, owned by tester@example.com. Returns (client, headers, scan_id)."""
    headers = register(api_client)
    pid = api_client.post("/projects", json={"name": "demo"}, headers=headers).json()["id"]
    r = api_client.post("/projects/%d/scans" % pid, headers=headers,
                        files={"file": ("demo.zip", zip_folder(DEMO), "application/zip")})
    assert r.status_code == 202, r.text
    return api_client, headers, r.json()["id"]


# ---------- list ----------

def test_findings_match_a_direct_engine_scan(scan_id):
    client, headers, sid = scan_id
    body = client.get("/scans/%d/findings" % sid, headers=headers).json()
    want = expected_findings()
    assert body["total"] == len(body["items"]) == len(want) > 0
    assert {key(i) for i in body["items"]} == {key(i) for i in want}
    risk = {key(i): i["risk"] for i in want}
    for item in body["items"]:
        assert all(k in item for k in CONTRACT)
        assert item["risk"] == risk[key(item)]
        assert item["scan_id"] == sid


def test_findings_are_sorted_riskiest_first(scan_id):
    client, headers, sid = scan_id
    items = client.get("/scans/%d/findings" % sid, headers=headers).json()["items"]
    assert [i["risk"] for i in items] == sorted((i["risk"] for i in items), reverse=True)


@pytest.mark.parametrize("severity", ["Critical", "High", "Medium", "Low"])
def test_severity_filter(scan_id, severity):
    client, headers, sid = scan_id
    body = client.get("/scans/%d/findings" % sid, headers=headers, params={"severity": severity}).json()
    want = [i for i in expected_findings() if i["severity"] == severity]
    assert body["total"] == len(body["items"]) == len(want)
    assert all(i["severity"] == severity for i in body["items"])


def test_file_filter_is_a_case_insensitive_substring(scan_id):
    client, headers, sid = scan_id
    want = [i for i in expected_findings() if "tokenservice" in i["file"].lower()]
    assert want                                                    # the demo has a Java file
    for text in ("TokenService", "tokenservice", ".java"):
        body = client.get("/scans/%d/findings" % sid, headers=headers, params={"file": text}).json()
        assert {key(i) for i in body["items"]} == {key(i) for i in want}


def test_severity_and_file_filters_combine(scan_id):
    client, headers, sid = scan_id
    body = client.get("/scans/%d/findings" % sid, headers=headers,
                      params={"severity": "High", "file": "keys.py"}).json()
    want = [i for i in expected_findings() if i["severity"] == "High" and "keys.py" in i["file"]]
    assert want and {key(i) for i in body["items"]} == {key(i) for i in want}


@pytest.mark.parametrize("text", ["%", "_", "\\"])
def test_like_characters_in_the_file_filter_mean_themselves(scan_id, text):
    client, headers, sid = scan_id
    want = [i for i in expected_findings() if text in i["file"]]
    body = client.get("/scans/%d/findings" % sid, headers=headers, params={"file": text}).json()
    assert body["total"] == len(want)                               # '%' alone must not match everything


def test_no_match_gives_an_empty_list_not_an_error(scan_id):
    client, headers, sid = scan_id
    r = client.get("/scans/%d/findings" % sid, headers=headers, params={"file": "no-such-file"})
    assert r.status_code == 200 and r.json() == {"items": [], "total": 0}


def test_unknown_severity_is_422(scan_id):
    client, headers, sid = scan_id
    assert client.get("/scans/%d/findings" % sid, headers=headers, params={"severity": "Severe"}).status_code == 422


def test_failed_scan_has_no_findings(api_client, monkeypatch):
    def boom(root, options=None):
        raise RuntimeError("detector exploded")
    monkeypatch.setattr("src.scanner.scan", boom)
    headers = register(api_client)
    pid = api_client.post("/projects", json={"name": "p"}, headers=headers).json()["id"]
    sid = api_client.post("/projects/%d/scans" % pid, headers=headers,
                          files={"file": ("d.zip", zip_folder(DEMO), "application/zip")}).json()["id"]
    r = api_client.get("/scans/%d/findings" % sid, headers=headers)
    assert r.status_code == 200 and r.json()["total"] == 0


# ---------- privacy ----------

def test_other_users_cannot_read_a_scans_findings_or_a_finding(scan_id):
    client, headers, sid = scan_id
    item = client.get("/scans/%d/findings" % sid, headers=headers).json()["items"][0]
    other = register(client, "other@example.com")
    assert client.get("/scans/%d/findings" % sid, headers=other).status_code == 404
    assert client.get("/findings/%d" % item["id"], headers=other).status_code == 404
    assert client.get("/findings/%d" % item["id"], headers=headers).status_code == 200


def test_unknown_scan_and_finding_are_404(auth_client):
    assert auth_client.get("/scans/999/findings").status_code == 404
    assert auth_client.get("/findings/999").status_code == 404


# ---------- detail ----------

def test_finding_detail_has_the_contract_fields_and_a_recommendation(scan_id):
    client, headers, sid = scan_id
    items = client.get("/scans/%d/findings" % sid, headers=headers).json()["items"]
    for item in items:
        d = client.get("/findings/%d" % item["id"], headers=headers).json()
        assert all(d[k] == item[k] for k in CONTRACT + ("id", "scan_id", "severity", "flags"))
        assert d["recommendation"]                                    # the engine's replacement advice
        assert d["chain"] and d["chain"][-1]["kind"] in ("sink", "source")        # Week 2, Day 4: see test_api_finding_detail.py
        assert d["context"] is None or d["context"]["highlight_line"] == item["line"]


def test_rsa_finding_recommends_ml_kem_and_ml_dsa(scan_id):
    client, headers, sid = scan_id
    rsa = next(i for i in client.get("/scans/%d/findings" % sid, headers=headers).json()["items"] if i["algo"] == "RSA")
    rec = client.get("/findings/%d" % rsa["id"], headers=headers).json()["recommendation"]
    assert "ML-KEM" in rec and "ML-DSA" in rec


def test_hndl_flag_follows_the_risk_model(scan_id):
    client, headers, sid = scan_id
    want = {key(i): i["hndl_flag"] for i in expected_findings()}
    for item in client.get("/scans/%d/findings" % sid, headers=headers).json()["items"]:
        assert item["hndl_flag"] == want[key(item)]
    assert any(want.values()) and not all(want.values())            # the demo has both kinds


# ---------- Friday checkpoint ----------

def test_friday_checkpoint_the_whole_flow_once(api_client):
    # sign up and log in
    assert api_client.post("/auth/signup", json={"email": "friday@example.com", "password": "correct horse"}).status_code == 201
    token = api_client.post("/auth/login", json={"email": "friday@example.com", "password": "correct horse"}).json()["access_token"]
    h = {"Authorization": "Bearer " + token}
    assert api_client.get("/auth/me", headers=h).json()["email"] == "friday@example.com"
    # project, upload, scan
    pid = api_client.post("/projects", json={"name": "checkpoint"}, headers=h).json()["id"]
    up = api_client.post("/projects/%d/scans" % pid, headers=h,
                         files={"file": ("demo.zip", zip_folder(DEMO), "application/zip")})
    assert up.status_code == 202 and up.json()["status"] == "queued"
    sid = up.json()["id"]
    scan = api_client.get("/scans/%d" % sid, headers=h).json()
    assert scan["status"] == "done" and scan["progress"] == 100
    want = expected_findings()
    assert scan["total_findings"] == len(want) and 0 < scan["risk_score"] <= 100
    # findings, filter, detail
    findings = api_client.get("/scans/%d/findings" % sid, headers=h).json()
    assert findings["total"] == len(want)
    high = api_client.get("/scans/%d/findings" % sid, headers=h, params={"severity": "High"}).json()
    assert 0 < high["total"] < findings["total"]
    detail = api_client.get("/findings/%d" % findings["items"][0]["id"], headers=h).json()
    assert detail["recommendation"] and detail["file"] == findings["items"][0]["file"]
    # the project list still shows the project
    assert [p["name"] for p in api_client.get("/projects", headers=h).json()] == ["checkpoint"]


# ---------- Week 2, Day 1: the web scan's filters ----------

def zip_files(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


PY_RSA = "from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n"


def _upload_and_list(client, files):
    headers = register(client)
    pid = client.post("/projects", json={"name": "p"}, headers=headers).json()["id"]
    sid = client.post("/projects/%d/scans" % pid, headers=headers,
                      files={"file": ("p.zip", zip_files(files), "application/zip")}).json()["id"]
    return client.get("/scans/%d/findings" % sid, headers=headers).json()["items"]


def test_a_web_scan_skips_test_folders_and_python_import_lines(api_client):
    items = _upload_and_list(api_client, {"app/keys.py": PY_RSA, "tests/test_keys.py": PY_RSA,
                                          "fixtures/sample.py": PY_RSA, "mocks/m.py": PY_RSA})
    assert {i["file"] for i in items} == {"app/keys.py"}
    assert {i["rule_id"] for i in items} == {"RSA-GEN-PYCRYPTODOME"}


def test_the_filters_can_be_turned_off_with_environment_variables(api_client, monkeypatch):
    monkeypatch.setenv("PQC_SKIP_TEST_DIRS", "0")
    monkeypatch.setenv("PQC_SKIP_PYTHON_IMPORTS", "0")
    items = _upload_and_list(api_client, {"app/keys.py": PY_RSA, "tests/test_keys.py": PY_RSA})
    assert {i["file"] for i in items} == {"app/keys.py", "tests/test_keys.py"}
    assert "RSA-IMPORT-PYCRYPTODOME" in {i["rule_id"] for i in items}


def test_the_demo_has_no_import_line_finding_in_a_web_scan(scan_id):
    client, headers, sid = scan_id
    items = client.get("/scans/%d/findings" % sid, headers=headers).json()["items"]
    assert not [i for i in items if i["rule_id"].startswith(("RSA-IMPORT", "ECC-IMPORT", "AES-IMPORT"))]
    assert len(items) == len(engine_scan(DEMO).findings) - 1        # only the import line in auth/keys.py is gone
