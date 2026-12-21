"""GET /dashboard: the home page summary."""
import io
import zipfile

from tests.conftest import register

RSA = "from Crypto.PublicKey import RSA\n\n\ndef make():\n    return RSA.generate(2048)\n"
SHA = "import hashlib\n\n\ndef hash_password(password):\n    return hashlib.sha1(password.encode()).hexdigest()\n"


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


def _scan(client, headers, project_id, files):
    r = client.post("/projects/%d/scans" % project_id, headers=headers, files={"file": ("p.zip", _zip(files), "application/zip")})
    assert r.status_code == 202, r.text
    return r.json()["id"]


def test_a_new_user_sees_an_empty_dashboard(api_client):
    headers = register(api_client)
    body = api_client.get("/dashboard", headers=headers).json()
    assert body["totals"] == {"projects": 0, "scans": 0, "findings": 0, "critical": 0, "high": 0, "avg_risk": None}
    assert body["projects"] == [] and body["top_findings"] == [] and body["recent_scans"] == []
    assert body["severity"] == {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}


def test_dashboard_needs_login(api_client):
    assert api_client.get("/dashboard", headers={"Authorization": ""}).status_code == 401


def test_dashboard_summarises_projects_scans_and_findings(api_client):
    headers = register(api_client)
    pid = api_client.post("/projects", json={"name": "shop"}, headers=headers).json()["id"]
    first = _scan(api_client, headers, pid, {"keys.py": RSA})
    second = _scan(api_client, headers, pid, {"keys.py": RSA, "pw.py": SHA})
    empty = api_client.post("/projects", json={"name": "blank"}, headers=headers).json()["id"]
    body = api_client.get("/dashboard", headers=headers).json()

    assert body["totals"]["projects"] == 2 and body["totals"]["scans"] == 2
    shop = next(p for p in body["projects"] if p["id"] == pid)
    assert shop["scans_count"] == 2 and shop["latest_scan"]["id"] == second and shop["latest_done"]["id"] == second
    assert [h["id"] for h in shop["history"]] == [first, second]                      # oldest first
    assert sum(shop["severity"].values()) == shop["latest_done"]["total_findings"]       # the newest scan only: no double counting
    assert "RSA" in shop["algorithms"] and shop["worst"] in ("Critical", "High", "Medium", "Low")
    blank = next(p for p in body["projects"] if p["id"] == empty)
    assert blank["latest_scan"] is None and blank["worst"] is None and blank["history"] == []

    assert body["totals"]["findings"] == sum(body["severity"].values()) == sum(body["algorithms"].values())
    assert body["totals"]["avg_risk"] is not None
    risks = [f["risk"] for f in body["top_findings"]]
    assert risks and risks == sorted(risks, reverse=True)
    assert all(f["project_name"] == "shop" and f["scan_id"] == second for f in body["top_findings"])
    assert [s["id"] for s in body["recent_scans"]] == [second, first]                  # newest first


def test_dashboard_never_shows_another_users_data(api_client):
    mine = register(api_client)
    pid = api_client.post("/projects", json={"name": "mine"}, headers=mine).json()["id"]
    _scan(api_client, mine, pid, {"keys.py": RSA})
    other = register(api_client, email="other@example.com")
    body = api_client.get("/dashboard", headers=other).json()
    assert body["totals"]["projects"] == 0 and body["top_findings"] == [] and body["recent_scans"] == []


def test_a_running_or_failed_scan_does_not_replace_the_finished_numbers(api_client):
    from backend import models
    from backend.db import get_db
    from backend.main import app
    headers = register(api_client)
    pid = api_client.post("/projects", json={"name": "p"}, headers=headers).json()["id"]
    done = _scan(api_client, headers, pid, {"keys.py": RSA})
    db = next(app.dependency_overrides[get_db]())
    db.add(models.Scan(project_id=pid, status="running", progress=40))
    db.commit()
    card = api_client.get("/dashboard", headers=headers).json()["projects"][0]
    assert card["latest_scan"]["status"] == "running" and card["latest_done"]["id"] == done
    assert sum(card["severity"].values()) > 0 and len(card["history"]) == 1


def test_dashboard_carries_the_stego_lab_summary(api_client):
    headers = register(api_client)
    empty = api_client.get("/dashboard", headers=headers).json()["stego"]
    assert empty == {"runs": 0, "hides": 0, "decrypts": 0, "compares": 0, "failed": 0, "avg_psnr": None, "best_ber": None, "recent": []}
    data = {"passphrase": "correct horse battery", "carrier_name": "music1.wav", "message_text": "hi"}
    run = api_client.post("/stego/hide", data=data, headers=headers).json()
    files = {n: (n, api_client.get(next(f["url"] for f in run["files"] if f["name"] == n), headers=headers).content) for n in ("stego.wav", "receiver.dk.enc")}
    api_client.post("/stego/decrypt", data={"passphrase": "correct horse battery"}, files={"stego": files["stego.wav"], "dk": files["receiver.dk.enc"]}, headers=headers)
    api_client.post("/stego/hide", data=dict(data, passphrase="short"), headers=headers)            # one failure
    s = api_client.get("/dashboard", headers=headers).json()["stego"]
    assert (s["runs"], s["hides"], s["decrypts"], s["compares"], s["failed"]) == (3, 1, 1, 0, 1)
    assert s["avg_psnr"] > 40 and s["best_ber"] == 0 and [r["kind"] for r in s["recent"]] == ["hide", "decrypt", "hide"]
    other = register(api_client, email="other@example.com")
    assert api_client.get("/dashboard", headers=other).json()["stego"]["runs"] == 0
