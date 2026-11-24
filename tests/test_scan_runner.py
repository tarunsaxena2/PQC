"""Week 1, Day 4: the background scan runner (status, progress, stored findings, failures)."""
import json
import os

import pytest

pytest.importorskip("sqlalchemy")
from sqlalchemy import create_engine, select  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from backend import models, scan_runner, uploads  # noqa: E402
from backend.db import Base  # noqa: E402

RSA_PY = "from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n"


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(uploads, "UPLOAD_ROOT", str(tmp_path / "uploads"))
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    yield session
    session.close()
    engine.dispose()


def make_scan(db, files=None, status="queued"):
    user = db.scalar(select(models.User))
    if user is None:
        user = models.User(email="runner@example.com", password_hash="x")
        db.add(user)
        db.flush()
    project = models.Project(owner_id=user.id, name="p")
    db.add(project)
    db.flush()
    scan = models.Scan(project_id=project.id, status=status)
    db.add(scan)
    db.commit()
    if files is not None:
        root = uploads.source_dir(scan.id)
        for rel, text in files.items():
            path = os.path.join(root, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
    return scan


def findings_of(db, scan_id):
    return db.scalars(select(models.FindingRow).where(models.FindingRow.scan_id == scan_id)).all()


# ---------- project score ----------

def test_project_score_rule():
    assert scan_runner.project_score([]) == 0.0
    assert scan_runner.project_score([80.0]) == 80.0
    assert scan_runner.project_score([100.0, 0.0]) == 85.0          # 0.7 x worst + 0.3 x average


# ---------- a normal scan ----------

def test_scan_ends_done_with_findings_stored(db):
    scan = make_scan(db, {"proj/keys.py": RSA_PY})
    scan_runner.execute_scan(scan.id, db)
    db.refresh(scan)
    assert scan.status == "done" and scan.progress == 100 and scan.error is None and scan.warning is None
    rows = findings_of(db, scan.id)
    assert scan.total_findings == len(rows) >= 1
    assert any(r.algo == "RSA" for r in rows)
    assert scan.risk_score == scan_runner.project_score([r.risk for r in rows])
    for r in rows:
        assert r.file and r.line >= 1 and 0 <= r.risk <= 100 and r.rule_id and r.severity
        assert isinstance(json.loads(r.flags), list)


def test_scan_with_no_crypto_is_done_with_zero(db):
    scan = make_scan(db, {"a.py": "print('hello')\n"})
    scan_runner.execute_scan(scan.id, db)
    db.refresh(scan)
    assert scan.status == "done" and scan.total_findings == 0 and scan.risk_score == 0.0


def test_status_is_running_while_the_engine_works(db, monkeypatch):
    from src.scanner import ScanResult
    scan = make_scan(db, {"a.py": "x = 1\n"})
    seen = {}

    def fake_scan(root, options=None):
        seen["status"] = db.get(models.Scan, scan.id).status
        seen["progress"] = db.get(models.Scan, scan.id).progress
        return ScanResult(findings=[])

    monkeypatch.setattr("src.scanner.scan", fake_scan)
    scan_runner.execute_scan(scan.id, db)
    assert seen["status"] == "running" and 0 < seen["progress"] < 100
    assert db.get(models.Scan, scan.id).status == "done"


def test_uploaded_files_are_kept_for_the_migrate_step(db):
    scan = make_scan(db, {"proj/keys.py": RSA_PY})
    scan_runner.execute_scan(scan.id, db)
    assert os.path.exists(os.path.join(uploads.source_dir(scan.id), "proj", "keys.py"))


# ---------- failures ----------

def test_engine_crash_becomes_failed_with_a_message_and_no_findings(db, monkeypatch):
    scan = make_scan(db, {"a.py": "x = 1\n"})

    def boom(root, options=None):
        raise RuntimeError("detector exploded")

    monkeypatch.setattr("src.scanner.scan", boom)
    scan_runner.execute_scan(scan.id, db)                            # must not raise
    db.refresh(scan)
    assert scan.status == "failed" and "detector exploded" in scan.error
    assert findings_of(db, scan.id) == [] and scan.total_findings is None


def test_missing_upload_folder_is_failed(db):
    scan = make_scan(db, files=None)
    scan_runner.execute_scan(scan.id, db)
    db.refresh(scan)
    assert scan.status == "failed" and "missing" in scan.error


def test_a_crash_after_scanning_leaves_no_half_saved_findings(db, monkeypatch):
    scan = make_scan(db, {"proj/keys.py": RSA_PY})

    def boom(findings, root):
        raise RuntimeError("context failed")

    monkeypatch.setattr("src.scan_service.attach_context", boom)
    scan_runner.execute_scan(scan.id, db)
    db.refresh(scan)
    assert scan.status == "failed" and findings_of(db, scan.id) == []


def test_unknown_scan_id_does_nothing(db):
    scan_runner.execute_scan(12345, db)                              # no error


# ---------- partial scans and restarts ----------

def test_a_scan_that_hit_the_time_limit_is_done_with_a_warning(db, monkeypatch):
    from src.scanner import ScanResult
    scan = make_scan(db, {"a.py": "x = 1\n"})
    monkeypatch.setattr("src.scanner.scan", lambda root, options=None: ScanResult(
        findings=[], timed_out=True, errors=["Scan stopped after 60 seconds: 5 of 9 files were not scanned"]))
    scan_runner.execute_scan(scan.id, db)
    db.refresh(scan)
    assert scan.status == "done" and scan.error is None and "Scan stopped" in scan.warning


def test_interrupted_scans_are_marked_failed_at_startup(db):
    queued = make_scan(db, status="queued")
    running = make_scan(db, status="running")
    done = make_scan(db, status="done")
    assert scan_runner.fail_interrupted_scans(db) == 2
    for s in (queued, running, done):
        db.refresh(s)
    assert queued.status == running.status == "failed" and "restarted" in queued.error
    assert done.status == "done" and done.error is None


# ---------- the web filters ----------

def test_the_runner_scans_with_the_web_filters_on(db, monkeypatch):
    from src.scanner import ScanResult
    scan = make_scan(db, {"a.py": "x = 1\n"})
    seen = {}

    def fake_scan(root, options=None):
        seen["options"] = options
        return ScanResult(findings=[])

    monkeypatch.delenv("PQC_SKIP_TEST_DIRS", raising=False)
    monkeypatch.delenv("PQC_SKIP_PYTHON_IMPORTS", raising=False)
    monkeypatch.setattr("src.scanner.scan", fake_scan)
    scan_runner.execute_scan(scan.id, db)
    assert seen["options"].skip_test_dirs is True and seen["options"].skip_python_imports is True


def test_test_folders_and_import_lines_do_not_become_findings(db):
    scan = make_scan(db, {
        "app/keys.py": "from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n",
        "tests/test_keys.py": RSA_PY,
        "fixtures/sample.py": RSA_PY,
    })
    scan_runner.execute_scan(scan.id, db)
    rows = findings_of(db, scan.id)
    assert {r.file for r in rows} == {"app/keys.py"}
    assert {r.rule_id for r in rows} == {"RSA-GEN-PYCRYPTODOME"}


def test_the_filters_can_be_turned_off(db, monkeypatch):
    monkeypatch.setenv("PQC_SKIP_TEST_DIRS", "0")
    monkeypatch.setenv("PQC_SKIP_PYTHON_IMPORTS", "0")
    scan = make_scan(db, {"app/keys.py": RSA_PY, "tests/test_keys.py": RSA_PY})
    scan_runner.execute_scan(scan.id, db)
    rows = findings_of(db, scan.id)
    assert {r.file for r in rows} == {"app/keys.py", "tests/test_keys.py"}
    assert "RSA-IMPORT-PYCRYPTODOME" in {r.rule_id for r in rows}
