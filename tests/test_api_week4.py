"""Week 4: roadmap, CBOM and PDF reports, ML-KEM demo endpoint, NIST timeline, seed script."""
import io
import json
import zipfile

import pytest

from tests.conftest import register

RSA = ("from Crypto.PublicKey import RSA\nfrom Crypto.Cipher import PKCS1_OAEP\n\n\ndef make():\n"
       "    key = RSA.generate(2048)\n    return PKCS1_OAEP.new(key)\n")
SHA = "import hashlib\n\n\ndef h(x):\n    return hashlib.md5(x).hexdigest()\n"


def zip_bytes(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


@pytest.fixture
def scanned(api_client):
    headers = register(api_client)
    pid = api_client.post("/projects", json={"name": "shop"}, headers=headers).json()["id"]
    r = api_client.post("/projects/%d/scans" % pid, headers=headers,
                        files={"file": ("p.zip", zip_bytes({"keys.py": RSA, "h.py": SHA}), "application/zip")})
    sid = r.json()["id"]
    assert api_client.get("/scans/%d" % sid, headers=headers).json()["status"] == "done"
    return api_client, headers, sid


# ---------- roadmap ----------

def test_roadmap_phases_and_top(scanned):
    client, headers, sid = scanned
    r = client.get("/scans/%d/roadmap" % sid, headers=headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] >= 2
    assert [p["phase"] for p in body["phases"]] == [0, 1, 2, 3]
    assert sum(p["count"] for p in body["phases"]) == body["total"]
    risks = [i["risk"] for i in body["top"]]
    assert risks == sorted(risks, reverse=True)
    # MD5 is classically weak: phase 0. RSA encryption: phase 1 (harvest now, decrypt later).
    phase_of = {i["algo"]: i["phase"] for p in body["phases"] for i in p["items"]}
    assert phase_of.get("RSA") == 1
    assert 0 in {i["phase"] for p in body["phases"] for i in p["items"] if i["file"].endswith("h.py")}
    assert all(i["finding_id"] for p in body["phases"] for i in p["items"])


def test_roadmap_mosca_assumptions_change_the_answer(scanned):
    client, headers, sid = scanned
    a = client.get("/scans/%d/roadmap" % sid, headers=headers, params={"years_to_crqc": 30}).json()
    b = client.get("/scans/%d/roadmap" % sid, headers=headers, params={"years_to_crqc": 5}).json()
    assert a["mosca"]["at_risk"] is False and b["mosca"]["at_risk"] is True
    assert b["assumptions"]["years_to_crqc"] == 5


def test_roadmap_rejects_bad_params_and_unknown_scan(scanned):
    client, headers, sid = scanned
    assert client.get("/scans/%d/roadmap" % sid, headers=headers, params={"sensitivity": 2}).status_code == 422
    assert client.get("/scans/9999/roadmap", headers=headers).status_code == 404


def test_roadmap_needs_login_and_is_private(scanned):
    client, headers, sid = scanned
    assert client.get("/scans/%d/roadmap" % sid, headers={"Authorization": ""}).status_code == 401
    other = register(client, email="other@example.com")
    assert client.get("/scans/%d/roadmap" % sid, headers=other).status_code == 404
    assert client.get("/scans/%d/report/pdf" % sid, headers=other).status_code == 404


def test_roadmap_flags_unverified_nist_dates(scanned):
    client, headers, sid = scanned
    body = client.get("/scans/%d/roadmap" % sid, headers=headers).json()
    assert body["nist_timeline"] and all(e["source"].startswith("https://csrc.nist.gov") for e in body["nist_timeline"])
    assert body["nist_all_verified"] is False          # flips only when you verify each date and edit nist_timeline.py


# ---------- reports ----------

def test_cbom_is_valid_cyclonedx_json(scanned):
    client, headers, sid = scanned
    r = client.get("/scans/%d/report/cbom" % sid, headers=headers)
    assert r.status_code == 200
    assert "attachment" in r.headers["content-disposition"]
    bom = json.loads(r.text)
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert bom["components"] and all(c["type"] == "cryptographic-asset" for c in bom["components"])


def test_pdf_report_downloads_and_reads_back(scanned):
    pypdf = pytest.importorskip("pypdf")
    client, headers, sid = scanned
    r = client.get("/scans/%d/report/pdf" % sid, headers=headers)
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    text = "\n".join(p.extract_text() for p in pypdf.PdfReader(io.BytesIO(r.content)).pages)
    assert "Post-quantum migration report" in text


def test_reports_wait_for_a_finished_scan(scanned):
    client, headers, sid = scanned
    from backend import models
    from backend.db import get_db
    from backend.main import app
    db = next(app.dependency_overrides[get_db]())
    scan = db.get(models.Scan, sid)
    scan.status = "running"
    db.commit()
    for path in ("roadmap", "report/cbom", "report/pdf"):
        assert client.get("/scans/%d/%s" % (sid, path), headers=headers).status_code == 409


def test_report_of_a_scan_with_no_findings(api_client):
    headers = register(api_client)
    pid = api_client.post("/projects", json={"name": "empty"}, headers=headers).json()["id"]
    sid = api_client.post("/projects/%d/scans" % pid, headers=headers,
                          files={"file": ("p.zip", zip_bytes({"a.py": "print(1)\n"}), "application/zip")}).json()["id"]
    assert api_client.get("/scans/%d/roadmap" % sid, headers=headers).json()["total"] == 0
    assert api_client.get("/scans/%d/report/cbom" % sid, headers=headers).status_code == 200
    assert api_client.get("/scans/%d/report/pdf" % sid, headers=headers).status_code == 200


# ---------- ML-KEM demo ----------

def test_mlkem_demo_default_and_sizes(auth_client):
    r = auth_client.post("/mlkem/demo")
    assert r.status_code == 200
    body = r.json()
    assert body["algorithm"] == "ML-KEM-768" and body["shared_secret_match"] is True
    assert body["sizes_bytes"] == {"encapsulation_key": 1184, "decapsulation_key": 2400, "ciphertext": 1088, "shared_secret": 32}
    assert "Educational" in body["warning"]


def test_mlkem_demo_never_returns_a_full_secret(auth_client):
    body = auth_client.post("/mlkem/demo", json={"param_set": "ML-KEM-512"}).json()
    assert body["algorithm"] == "ML-KEM-512"
    for part in body["preview"].values():
        assert part["hex"].endswith("...") and len(part["hex"]) < 30


def test_mlkem_demo_rejects_unknown_set_and_needs_login(api_client, auth_client):
    assert auth_client.post("/mlkem/demo", json={"param_set": "ML-KEM-999"}).status_code == 422
    api_client.headers.pop("Authorization", None)
    assert api_client.post("/mlkem/demo").status_code == 401


# ---------- NIST timeline and seed ----------

def test_nist_timeline_entries_are_complete():
    from datetime import date
    from backend.nist_timeline import TIMELINE
    ids = [e["id"] for e in TIMELINE]
    assert len(ids) == len(set(ids))
    for e in TIMELINE:
        assert e["source"].startswith("https://csrc.nist.gov") and e["title"] and e["detail"]
        if e["date"]:
            date.fromisoformat(e["date"])
        if e["verified"]:
            assert e["checked_on"], "a verified entry needs the date you checked it"


def test_seed_creates_a_demo_account_with_a_finished_scan(tmp_path, monkeypatch):
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import sessionmaker
    from backend import db as dbmod, models, scan_runner, seed, uploads
    engine = create_engine("sqlite:///%s" % (tmp_path / "t.db"), connect_args={"check_same_thread": False})
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    for mod in (dbmod, seed, scan_runner):
        monkeypatch.setattr(mod, "SessionLocal", Session)
    monkeypatch.setattr(dbmod, "engine", engine)
    monkeypatch.setattr(uploads, "UPLOAD_ROOT", str(tmp_path / "up"))
    assert seed.seed().startswith("seeded")
    assert seed.seed() == "already seeded"
    with Session() as s:
        scan = s.scalar(select(models.Scan))
        assert scan.status == "done" and scan.total_findings > 0
