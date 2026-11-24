"""Week 1, Day 3: project upload endpoint and the safe-extraction rules.

The first group needs only backend/uploads.py (no web packages). The second group tests the
endpoint through the API.
"""
import io
import os
import stat
import zipfile

import pytest

from backend import uploads
from src.ingest import Limits
from tests.conftest import register


def make_zip(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


GOOD = {"proj/auth/keys.py": b"from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n", "proj/readme.txt": b"hi\n"}
SLIP_NAMES = ["../evil.py", "a/../../evil.py", "/etc/evil.py", "C:/evil.py", "..\\evil.py"]


def symlink_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(info, "/etc/passwd")
    return buf.getvalue()


# ---------- uploads.py on its own ----------

@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setattr(uploads, "UPLOAD_ROOT", str(tmp_path / "uploads"))
    return tmp_path / "uploads"


def test_good_zip_is_extracted_under_the_scan_folder(root):
    dest, count = uploads.save_and_extract(7, make_zip(GOOD))
    assert count == 2
    assert dest == str(root / "scan_7" / "src")
    assert (root / "scan_7" / "src" / "proj" / "auth" / "keys.py").exists()


@pytest.mark.parametrize("name", SLIP_NAMES)
def test_zip_slip_is_rejected_and_nothing_is_left(root, tmp_path, name):
    with pytest.raises(uploads.UploadRejected) as err:
        uploads.save_and_extract(1, make_zip({name: b"x"}))
    assert err.value.status_code == 400
    assert not (root / "scan_1").exists()
    assert not (tmp_path / "evil.py").exists() and not (root / "evil.py").exists()


@pytest.mark.parametrize("data", [b"this is not a zip", symlink_zip(), make_zip({"big.txt": b"\0" * 3 * 1024 * 1024})],
                         ids=["not-a-zip", "symlink", "zip-bomb"])
def test_other_bad_archives_are_rejected(root, data):
    with pytest.raises(uploads.UploadRejected) as err:
        uploads.save_and_extract(2, data)
    assert err.value.status_code == 400
    assert not (root / "scan_2").exists()


def test_too_many_files_is_rejected(root, monkeypatch):
    monkeypatch.setattr(uploads, "limits", lambda: Limits(max_files=3))
    with pytest.raises(uploads.UploadRejected):
        uploads.save_and_extract(3, make_zip({"f%d.py" % i: b"x" for i in range(5)}))
    assert not (root / "scan_3").exists()


def test_read_limited_counts_the_real_size(monkeypatch):
    monkeypatch.setattr(uploads, "MAX_UPLOAD_BYTES", 1024)
    assert len(uploads.read_limited(io.BytesIO(b"x" * 100))) == 100
    with pytest.raises(uploads.UploadRejected) as big:
        uploads.read_limited(io.BytesIO(b"x" * 2000))
    assert big.value.status_code == 413
    with pytest.raises(uploads.UploadRejected) as empty:
        uploads.read_limited(io.BytesIO(b""))
    assert empty.value.status_code == 400


# ---------- the endpoint ----------

def _project(client, headers, name="demo"):
    r = client.post("/projects", json={"name": name}, headers=headers)
    assert r.status_code == 201
    return r.json()["id"]


def _upload(client, headers, project_id, data, name="repo.zip"):
    return client.post("/projects/%d/scans" % project_id, files={"file": (name, data, "application/zip")},
                       headers=headers)


def test_upload_creates_a_queued_scan_and_extracts_the_code(api_client):
    headers = register(api_client)
    pid = _project(api_client, headers)
    r = _upload(api_client, headers, pid, make_zip(GOOD))
    assert r.status_code == 202, r.text
    body = r.json()
    assert body["status"] == "queued" and body["progress"] == 0 and body["project_id"] == pid
    assert "source_path" not in body                                    # the server path is never exposed
    keys = os.path.join(uploads.source_dir(body["id"]), "proj", "auth", "keys.py")
    assert os.path.exists(keys)


def test_get_scan_returns_the_row(api_client):
    headers = register(api_client)
    scan_id = _upload(api_client, headers, _project(api_client, headers), make_zip(GOOD)).json()["id"]
    r = api_client.get("/scans/%d" % scan_id, headers=headers)
    assert r.status_code == 200 and r.json()["id"] == scan_id
    assert r.json()["status"] in ("queued", "running", "done")      # the background scan has usually finished already


def test_upload_needs_a_login(api_client):
    r = api_client.post("/projects/1/scans", files={"file": ("a.zip", make_zip(GOOD), "application/zip")})
    assert r.status_code == 401


def test_cannot_upload_to_or_read_from_someone_elses_project(api_client):
    alice = register(api_client, "alice@example.com")
    bob = register(api_client, "bob@example.com")
    pid = _project(api_client, alice)
    assert _upload(api_client, bob, pid, make_zip(GOOD)).status_code == 404
    scan_id = _upload(api_client, alice, pid, make_zip(GOOD)).json()["id"]
    assert api_client.get("/scans/%d" % scan_id, headers=bob).status_code == 404
    assert api_client.get("/scans/%d" % scan_id, headers=alice).status_code == 200


def test_unknown_project_is_404(api_client):
    headers = register(api_client)
    assert _upload(api_client, headers, 999, make_zip(GOOD)).status_code == 404


@pytest.mark.parametrize("name", SLIP_NAMES)
def test_malicious_zip_is_rejected_with_no_scan_row(api_client, name):
    headers = register(api_client)
    pid = _project(api_client, headers)
    r = _upload(api_client, headers, pid, make_zip({name: b"x"}))
    assert r.status_code == 400 and "Unsafe path" in r.json()["detail"]
    assert api_client.get("/scans/1", headers=headers).status_code == 404       # nothing was created
    assert not os.path.exists(uploads.scan_dir(1))


@pytest.mark.parametrize("data", [b"not a zip at all", b"", symlink_zip(),
                                  make_zip({"big.txt": b"\0" * 3 * 1024 * 1024})],
                         ids=["not-a-zip", "empty", "symlink", "zip-bomb"])
def test_other_bad_uploads_give_400(api_client, data):
    headers = register(api_client)
    pid = _project(api_client, headers)
    r = _upload(api_client, headers, pid, data)
    assert r.status_code == 400
    assert api_client.get("/scans/1", headers=headers).status_code == 404


def test_missing_file_field_is_422(api_client):
    headers = register(api_client)
    pid = _project(api_client, headers)
    assert api_client.post("/projects/%d/scans" % pid, headers=headers).status_code == 422


def test_upload_over_the_size_limit_is_413(api_client, monkeypatch):
    monkeypatch.setattr(uploads, "MAX_UPLOAD_BYTES", 1024 * 1024)
    headers = register(api_client)
    pid = _project(api_client, headers)
    big = make_zip({"noise.bin": os.urandom(1200 * 1024)})                 # incompressible, just over 1 MB
    r = _upload(api_client, headers, pid, big)
    assert r.status_code == 413
    assert api_client.get("/scans/1", headers=headers).status_code == 404


def test_huge_content_length_is_refused_before_reading(api_client, monkeypatch):
    monkeypatch.setattr(uploads, "MAX_UPLOAD_BYTES", 1024 * 1024)
    headers = register(api_client)
    pid = _project(api_client, headers)
    huge = make_zip({"noise.bin": os.urandom(2500 * 1024)})                 # over MAX + 1 MB of headroom
    assert _upload(api_client, headers, pid, huge).status_code == 413


def test_two_uploads_get_separate_folders(api_client):
    headers = register(api_client)
    pid = _project(api_client, headers)
    a = _upload(api_client, headers, pid, make_zip({"a.py": b"x=1\n"})).json()["id"]
    b = _upload(api_client, headers, pid, make_zip({"b.py": b"y=2\n"})).json()["id"]
    assert a != b
    assert os.path.exists(os.path.join(uploads.source_dir(a), "a.py"))
    assert not os.path.exists(os.path.join(uploads.source_dir(a), "b.py"))


# ---------- Day 4: the scan runs in the background ----------
# The test client finishes background tasks before it returns, so after the upload the scan is already done.

def test_scan_runs_in_the_background_and_ends_done(api_client):
    headers = register(api_client)
    pid = _project(api_client, headers)
    r = _upload(api_client, headers, pid, make_zip(GOOD))
    assert r.json()["status"] == "queued"                           # the upload response is taken before the task runs
    s = api_client.get("/scans/%d" % r.json()["id"], headers=headers).json()
    assert s["status"] == "done" and s["progress"] == 100 and s["error"] is None
    assert s["total_findings"] >= 1 and 0 < s["risk_score"] <= 100


def test_scan_of_a_project_without_crypto_finishes_with_zero_findings(api_client):
    headers = register(api_client)
    r = _upload(api_client, headers, _project(api_client, headers), make_zip({"a.py": b"print('hi')\n"}))
    s = api_client.get("/scans/%d" % r.json()["id"], headers=headers).json()
    assert s["status"] == "done" and s["total_findings"] == 0 and s["risk_score"] == 0.0


def test_a_failed_scan_reports_its_error_through_the_api(api_client, monkeypatch):
    def boom(root, options=None):
        raise RuntimeError("detector exploded")

    monkeypatch.setattr("src.scanner.scan", boom)
    headers = register(api_client)
    r = _upload(api_client, headers, _project(api_client, headers), make_zip(GOOD))
    assert r.status_code == 202                                     # the upload itself was fine
    resp = api_client.get("/scans/%d" % r.json()["id"], headers=headers)
    assert resp.status_code == 200
    assert resp.json()["status"] == "failed" and "detector exploded" in resp.json()["error"]


def test_the_uploaded_files_stay_after_the_scan(api_client):
    headers = register(api_client)
    scan_id = _upload(api_client, headers, _project(api_client, headers), make_zip(GOOD)).json()["id"]
    assert os.path.exists(os.path.join(uploads.source_dir(scan_id), "proj", "auth", "keys.py"))
