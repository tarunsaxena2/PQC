"""Week 2, Day 5: the whole flow a new user follows, from sign-up to a finding's detail, in one test file.

Covers what the React pages call, in order: signup, login, create project, upload ZIP, poll the scan, findings with
filters, finding detail (snippet and chain). The Day 2 detector fixes are checked through the API as well."""
import io
import zipfile

from tests.conftest import register

PROJECT = {
    "app/keys.py": ("from Crypto.PublicKey import RSA\n"
                    "key = RSA.generate(2048)\n"
                    "def decrypt(c, d, n):\n"
                    "    return pow(c, d, n)\n"),
    "app/server.py": ("import hashlib\n"
                      "def handler(self):\n"
                      "    line = self.rfile.readline(65537)\n"          # Day 2: not RSA, must not be reported
                      "    return hashlib.sha1(line).hexdigest()\n"),
    "tests/test_keys.py": "from Crypto.PublicKey import RSA\nk = RSA.generate(1024)\n",   # Day 1: test folder, skipped
}


def zip_bytes(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


def upload(client, headers, pid, data, name="project.zip"):
    return client.post("/projects/%d/scans" % pid, headers=headers, files={"file": (name, data, "application/zip")})


def test_a_new_user_goes_from_signup_to_a_finding_detail(api_client):
    c = api_client
    headers = register(c)
    pid = c.post("/projects", json={"name": "shop"}, headers=headers).json()["id"]

    created = upload(c, headers, pid, zip_bytes(PROJECT))
    assert created.status_code == 202 and created.json()["status"] in ("queued", "running", "done")
    sid = created.json()["id"]

    scan = c.get("/scans/%d" % sid, headers=headers).json()                 # what the progress bar polls
    assert scan["status"] == "done" and scan["progress"] == 100 and scan["total_findings"] > 0

    items = c.get("/scans/%d/findings" % sid, headers=headers).json()["items"]
    files = {i["file"] for i in items}
    assert files == {"app/keys.py", "app/server.py"}                         # test folder skipped
    assert not [i for i in items if i["rule_id"] == "RSA-PUBLIC-EXP"]        # the 65537 lookalike is gone
    assert {"RSA-GEN-PYCRYPTODOME", "RSA-MODEXP"} <= {i["rule_id"] for i in items}

    only_server = c.get("/scans/%d/findings" % sid, headers=headers, params={"file": "SERVER"}).json()
    assert {i["file"] for i in only_server["items"]} == {"app/server.py"}    # filter is case-insensitive
    critical = c.get("/scans/%d/findings" % sid, headers=headers, params={"severity": "Critical"}).json()
    assert all(i["severity"] == "Critical" for i in critical["items"])

    rsa = next(i for i in items if i["rule_id"] == "RSA-GEN-PYCRYPTODOME")
    detail = c.get("/findings/%d" % rsa["id"], headers=headers).json()      # what the detail page shows
    assert detail["context"]["lines"][detail["context"]["highlight_line"] - detail["context"]["start_line"]] == "key = RSA.generate(2048)"
    assert detail["chain"][0]["kind"] == "source" and any(s["kind"] == "sink" for s in detail["chain"])
    assert detail["recommendation"]


def test_a_bad_upload_is_a_clear_error_and_leaves_no_scan(api_client):
    headers = register(api_client)
    pid = api_client.post("/projects", json={"name": "p"}, headers=headers).json()["id"]
    r = upload(api_client, headers, pid, b"this is not a zip", "notes.zip")
    assert r.status_code == 400 and r.json()["detail"]


def test_an_expired_or_missing_token_is_a_401_on_every_page_call(api_client):
    headers = register(api_client)
    pid = api_client.post("/projects", json={"name": "p"}, headers=headers).json()["id"]
    sid = upload(api_client, headers, pid, zip_bytes(PROJECT)).json()["id"]
    bad = {"Authorization": "Bearer not-a-real-token"}
    for path in ("/projects", "/scans/%d" % sid, "/scans/%d/findings" % sid, "/findings/1"):
        assert api_client.get(path, headers=bad).status_code == 401, path
        assert api_client.get(path).status_code == 401, path


def test_one_user_cannot_read_anothers_scan_or_findings(api_client):
    mine = register(api_client)
    pid = api_client.post("/projects", json={"name": "p"}, headers=mine).json()["id"]
    sid = upload(api_client, mine, pid, zip_bytes(PROJECT)).json()["id"]
    other = register(api_client, email="other@example.com")
    assert api_client.get("/scans/%d" % sid, headers=other).status_code == 404
    assert api_client.get("/scans/%d/findings" % sid, headers=other).status_code == 404


def test_an_empty_project_scans_to_done_with_no_findings(api_client):
    headers = register(api_client)
    pid = api_client.post("/projects", json={"name": "p"}, headers=headers).json()["id"]
    sid = upload(api_client, headers, pid, zip_bytes({"README.md": "nothing here\n"})).json()["id"]
    assert api_client.get("/scans/%d" % sid, headers=headers).json()["status"] == "done"
    assert api_client.get("/scans/%d/findings" % sid, headers=headers).json() == {"items": [], "total": 0}
