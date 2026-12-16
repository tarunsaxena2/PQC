"""Week 3: the migrate API end to end - dry run, apply, polling, download, rollback, re-scan, history."""
import hashlib
import io
import os
import zipfile

import pytest

pytest.importorskip("libcst")

from tests.conftest import register  # noqa: E402

AUTH = ("import hashlib\n\n\ndef hash_password(password):\n"
        "    return hashlib.sha1(password.encode()).hexdigest()\n")
SIGN = ("from cryptography.hazmat.primitives.asymmetric import ec\nfrom cryptography.hazmat.primitives import hashes\n\n\n"
        "def sign(key, data):\n    return key.sign(data, ec.ECDSA(hashes.SHA256()))\n")


def zip_bytes(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


def tree_hash(root):
    out = {}
    for dirpath, _d, files in os.walk(root):
        for name in files:
            with open(os.path.join(dirpath, name), "rb") as fh:
                out[os.path.relpath(os.path.join(dirpath, name), root)] = hashlib.sha256(fh.read()).hexdigest()
    return out


@pytest.fixture
def scanned(api_client):
    """A logged-in client with one finished scan of a small project."""
    def make(files, email="tester@example.com"):
        headers = register(api_client, email=email)
        pid = api_client.post("/projects", json={"name": "shop"}, headers=headers).json()["id"]
        r = api_client.post("/projects/%d/scans" % pid, headers=headers,
                            files={"file": ("p.zip", zip_bytes(files), "application/zip")})
        sid = r.json()["id"]
        assert api_client.get("/scans/%d" % sid, headers=headers).json()["status"] == "done"
        return headers, pid, sid
    return api_client, make


def plan(client, headers, sid, **params):
    r = client.post("/scans/%d/migrate" % sid, headers=headers, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def apply(client, headers, sid, accept, run_tests=True):
    return client.post("/scans/%d/migrate" % sid, headers=headers, params={"dry_run": "false"},
                       json={"accept": accept, "run_tests": run_tests})


def uploaded_root(sid):
    from backend import uploads
    return uploads.source_dir(sid)


# ---------- dry run ----------

def test_dry_run_is_the_default_returns_a_diff_and_writes_nothing(scanned):
    client, make = scanned
    headers, _pid, sid = make({"app/auth.py": AUTH, "app/sign.py": SIGN})
    before = tree_hash(uploaded_root(sid))
    p = plan(client, headers, sid)                                           # no query parameter: still a dry run
    assert p["dry_run"] is True and p["scan_id"] == sid
    items = {i["id"]: i for i in p["items"]}
    assert items["app/auth.py#A"]["applicable"] and "hashlib.sha256" in items["app/auth.py#A"]["diff"]
    assert items["app/auth.py#A"]["before"] and items["app/auth.py#A"]["after"] and items["app/auth.py#A"]["default_selected"]
    assert items["app/sign.py#C"]["applicable"] is False and "3309" in items["app/sign.py#C"]["suggestions"][0]["text"]
    assert p["summary"]["A"] == 1 and p["summary"]["C"] >= 1 and p["summary"]["applicable"] == 1
    assert tree_hash(uploaded_root(sid)) == before                           # the files are untouched
    assert not os.path.exists(os.path.join(os.path.dirname(uploaded_root(sid)), "migrations"))


def test_the_plan_needs_a_finished_scan_and_a_owner(scanned):
    client, make = scanned
    headers, _pid, sid = make({"app/auth.py": AUTH})
    other = register(client, email="other@example.com")
    assert client.post("/scans/%d/migrate" % sid, headers=other).status_code == 404
    assert client.post("/scans/999/migrate", headers=headers).status_code == 404
    assert client.post("/scans/%d/migrate" % sid).status_code == 401


# ---------- apply ----------

def test_apply_level_a_rescans_the_patched_copy_and_offers_the_zip(scanned):
    client, make = scanned
    headers, pid, sid = make({"app/auth.py": AUTH, "README.md": "hello\n"})
    original = tree_hash(uploaded_root(sid))
    r = apply(client, headers, sid, ["app/auth.py#A"])
    assert r.status_code == 202 and r.json()["status"] in ("queued", "applying", "testing", "rescanning", "done")
    mid = r.json()["id"]
    m = client.get("/migrations/%d" % mid, headers=headers).json()           # the background task has finished by now
    assert m["status"] == "done", m
    assert m["new_scan_id"] and m["changed_files"] == ["app/auth.py"]
    assert m["risk_before"] is not None and m["risk_after"] is not None and m["risk_after"] < m["risk_before"]
    assert any("no tests" in w for w in m["warnings"])
    assert m["download_url"] == "/migrations/%d/download" % mid

    z = client.get(m["download_url"], headers=headers)
    assert z.status_code == 200 and z.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(z.content)) as zf:
        assert b"sha256" in zf.read("app/auth.py") and zf.read("README.md") == b"hello\n"
    assert tree_hash(uploaded_root(sid)) == original                         # the upload is never overwritten
    assert b"sha1" in open(os.path.join(uploaded_root(sid), "app", "auth.py"), "rb").read()


def test_the_new_scan_is_a_real_scan_of_the_patched_code(scanned):
    client, make = scanned
    headers, _pid, sid = make({"app/auth.py": AUTH})
    mid = apply(client, headers, sid, ["app/auth.py#A"]).json()["id"]
    new_id = client.get("/migrations/%d" % mid, headers=headers).json()["new_scan_id"]
    rules = [f["rule_id"] for f in client.get("/scans/%d/findings" % new_id, headers=headers).json()["items"]]
    assert "HASH-WEAK" not in rules


def test_level_c_unknown_and_empty_selections_are_refused(scanned):
    client, make = scanned
    headers, _pid, sid = make({"app/auth.py": AUTH, "app/sign.py": SIGN})
    assert apply(client, headers, sid, ["app/sign.py#C"]).status_code == 400
    assert "cannot be applied" in apply(client, headers, sid, ["app/sign.py#C"]).json()["detail"]
    assert apply(client, headers, sid, ["nope.py#A"]).status_code == 400
    assert apply(client, headers, sid, []).status_code == 400


def test_a_patch_that_breaks_the_projects_tests_is_rolled_back(scanned):
    client, make = scanned
    files = {"app/__init__.py": "", "app/auth.py": AUTH,
             "tests/test_auth.py": "from app.auth import hash_password\n\n\ndef test_len():\n    assert len(hash_password('x')) == 40\n"}
    headers, pid, sid = make(files)
    mid = apply(client, headers, sid, ["app/auth.py#A"]).json()["id"]
    m = client.get("/migrations/%d" % mid, headers=headers).json()
    assert m["status"] == "rolled_back" and "rolled back" in m["reason"]
    assert m["tests"]["baseline"]["status"] == "passed" and m["tests"]["patched"]["status"] == "failed"
    assert m["new_scan_id"] is None and m["download_url"] is None
    assert client.get("/migrations/%d/download" % mid, headers=headers).status_code == 409
    assert len(client.get("/projects/%d/scans" % pid, headers=headers).json()) == 1       # no re-scan was created


def test_run_tests_false_skips_the_tests(scanned):
    client, make = scanned
    files = {"app/__init__.py": "", "app/auth.py": AUTH,
             "tests/test_auth.py": "from app.auth import hash_password\n\n\ndef test_len():\n    assert len(hash_password('x')) == 40\n"}
    headers, _pid, sid = make(files)
    mid = apply(client, headers, sid, ["app/auth.py#A"], run_tests=False).json()["id"]
    assert client.get("/migrations/%d" % mid, headers=headers).json()["status"] == "done"


# ---------- level B ----------

KEX = ("from cryptography.hazmat.primitives.asymmetric import ec\n\n\ndef agree(priv, peer):\n"
       "    shared = priv.exchange(ec.ECDH(), peer)\n    return shared\n")


def test_level_b_adds_the_hybrid_helper_to_the_patched_zip(scanned):
    client, make = scanned
    headers, _pid, sid = make({"app/kex.py": KEX})
    items = {i["id"]: i for i in plan(client, headers, sid)["items"]}
    assert "app/kex.py#B" in items and not items["app/kex.py#B"]["default_selected"]
    assert "pqc_hybrid.py" in items["app/kex.py#B"]["added_files"][0] and any("1216" in n for n in items["app/kex.py#B"]["notes"])
    mid = apply(client, headers, sid, ["app/kex.py#B"], run_tests=False).json()["id"]
    m = client.get("/migrations/%d" % mid, headers=headers).json()
    assert m["status"] == "done", m
    with zipfile.ZipFile(io.BytesIO(client.get(m["download_url"], headers=headers).content)) as zf:
        assert b"kem_encapsulate(peer)" in zf.read("app/kex.py") and b"HybridKEM" in zf.read("app/pqc_hybrid.py")


# ---------- history and lists ----------

def test_history_lists_the_upload_and_the_patched_scan_in_order(scanned):
    client, make = scanned
    headers, pid, sid = make({"app/auth.py": AUTH})
    mid = apply(client, headers, sid, ["app/auth.py#A"]).json()["id"]
    rows = client.get("/projects/%d/scans" % pid, headers=headers).json()
    assert [r["kind"] for r in rows] == ["upload", "patched"]
    assert rows[1]["parent_scan_id"] == sid and rows[1]["migration_id"] == mid
    assert rows[0]["risk_score"] > rows[1]["risk_score"]
    listed = client.get("/scans/%d/migrations" % sid, headers=headers).json()
    assert [m["id"] for m in listed] == [mid]


def test_history_and_migrations_are_private(scanned):
    client, make = scanned
    headers, pid, sid = make({"app/auth.py": AUTH})
    mid = apply(client, headers, sid, ["app/auth.py#A"]).json()["id"]
    other = register(client, email="other@example.com")
    assert client.get("/projects/%d/scans" % pid, headers=other).status_code == 404
    assert client.get("/migrations/%d" % mid, headers=other).status_code == 404
    assert client.get("/migrations/%d/download" % mid, headers=other).status_code == 404
    assert client.get("/scans/%d/migrations" % sid, headers=other).status_code == 404
