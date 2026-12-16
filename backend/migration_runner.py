"""
migration_runner.py - runs one "apply patches" request in the background (Week 3, Days 3-4).

    run_migration(migration_id)        BackgroundTasks entry point (opens its own session)
    execute_migration(mid, db)         the same work with a session you pass in (tests)
    fail_interrupted_migrations(db)    at startup: migrations left in progress by a stopped server become failed

Steps (the status the page polls): applying -> testing -> rescanning -> done
  - applying/testing: src/migrator/flow.py applies the chosen items to a COPY of the upload and, when asked, runs the
    project's own tests before and after. If they were green and now are not: status rolled_back with the reason, the copy is deleted.
  - rescanning: the patched copy becomes a new scan of the same project (same engine and filters as an upload), so the page
    can show the risk score before and after. History lists it with kind "patched".
Never raises: any problem becomes status "failed" with a message. The uploaded code is only read.
"""
import json
import logging
import os
import shutil
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import finding_views, models, scan_runner, uploads
from .db import SessionLocal

log = logging.getLogger("uvicorn.error")
TEST_TIMEOUT = int(os.environ.get("PQC_TEST_TIMEOUT", "120"))


def migration_dir(scan_id, migration_id):
    return os.path.join(uploads.scan_dir(scan_id), "migrations", str(migration_id))


def zip_path(scan_id, migration_id):
    return os.path.join(migration_dir(scan_id, migration_id), "patched.zip")


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _set(db, mig, **fields):
    for key, value in fields.items():
        setattr(mig, key, value)
    db.commit()


def _short(exc):
    text = "%s: %s" % (type(exc).__name__, exc)
    return text if len(text) <= 300 else text[:297] + "..."


def findings_of(db, scan_id):
    return [finding_views.to_finding(r) for r in db.scalars(select(models.FindingRow).where(models.FindingRow.scan_id == scan_id))]


def execute_migration(migration_id, db: Session):
    mig = db.get(models.Migration, migration_id)
    if mig is None:
        return
    try:
        from src.migrator import flow

        scan = db.get(models.Scan, mig.scan_id)
        root = uploads.source_dir(scan.id)
        if not os.path.isdir(root):
            raise FileNotFoundError("the uploaded code is missing on the server")
        _set(db, mig, status="applying", risk_before=scan.risk_score)
        out_dir = migration_dir(scan.id, mig.id)

        def step(name):
            if name in ("applying", "testing"):
                _set(db, mig, status=name)

        outcome = flow.migrate(root, out_dir, findings_of(db, scan.id), json.loads(mig.selected), run_tests=bool(mig.run_tests),
                               timeout=TEST_TIMEOUT, on_step=step)
        keep = {k: outcome[k] for k in ("items", "warnings", "tests", "changed_files", "added_files")}
        if outcome["status"] in ("rolled_back", "nothing_applied"):
            _set(db, mig, status="rolled_back" if outcome["status"] == "rolled_back" else "failed", reason=outcome["reason"],
                 result=json.dumps(keep), finished_at=_now())
            return

        _set(db, mig, status="rescanning", result=json.dumps(keep))
        new = models.Scan(project_id=scan.project_id, status="queued")
        db.add(new)
        db.commit()
        shutil.copytree(outcome["patched_dir"], uploads.source_dir(new.id))
        shutil.rmtree(outcome["patched_dir"], ignore_errors=True)            # the ZIP holds the same files
        _set(db, mig, new_scan_id=new.id)
        scan_runner.execute_scan(new.id, db)
        new = db.get(models.Scan, new.id)
        if new.status == "done":
            _set(db, mig, status="done", risk_after=new.risk_score, finished_at=_now())
        else:                                                                 # patched, but the re-scan itself failed
            keep["warnings"] = keep["warnings"] + ["The re-scan of the patched code failed: %s" % (new.error or "unknown error")]
            _set(db, mig, status="done", result=json.dumps(keep), finished_at=_now())
    except Exception as exc:
        db.rollback()
        log.exception("migration %s failed", migration_id)
        mig = db.get(models.Migration, migration_id)
        if mig is not None:
            _set(db, mig, status="failed", reason=_short(exc), finished_at=_now())


def run_migration(migration_id):
    db = SessionLocal()
    try:
        execute_migration(migration_id, db)
    finally:
        db.close()


def fail_interrupted_migrations(db: Session):
    stuck = db.scalars(select(models.Migration).where(models.Migration.status.in_(("queued", "applying", "testing", "rescanning")))).all()
    for mig in stuck:
        mig.status = "failed"
        mig.reason = "The server restarted before this migration finished. Start it again."
        mig.finished_at = _now()
    db.commit()
    return len(stuck)
