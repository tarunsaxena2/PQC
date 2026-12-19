"""
seed.py - makes the demo account and one finished scan, so the Docker demo needs no setup.

    python -m backend.seed            idempotent: does nothing if the demo account already has a project

Account: demo@example.com / correct horse   (change with PQC_DEMO_EMAIL / PQC_DEMO_PASSWORD). The scanned code is demo/sample_repo.
"""
import io
import os
import zipfile

from sqlalchemy import select

from . import models, scan_runner, uploads
from .db import SessionLocal, init_db
from .security import hash_password

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EMAIL = os.environ.get("PQC_DEMO_EMAIL", "demo@example.com")
PASSWORD = os.environ.get("PQC_DEMO_PASSWORD", "correct horse")


def _zip_of(folder):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for dirpath, dirs, files in os.walk(folder):
            dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git")]
            for name in files:
                full = os.path.join(dirpath, name)
                z.write(full, os.path.relpath(full, folder))
    return buf.getvalue()


def seed():
    init_db()
    with SessionLocal() as db:
        user = db.scalar(select(models.User).where(models.User.email == EMAIL))
        if user is None:
            user = models.User(email=EMAIL, password_hash=hash_password(PASSWORD))
            db.add(user)
            db.commit()
        if db.scalar(select(models.Project).where(models.Project.owner_id == user.id)):
            return "already seeded"
        project = models.Project(owner_id=user.id, name="Sample shop (demo)")
        db.add(project)
        db.flush()
        scan = models.Scan(project_id=project.id, status="queued", progress=0)
        db.add(scan)
        db.flush()
        uploads.save_and_extract(scan.id, _zip_of(os.path.join(ROOT, "demo", "sample_repo")))
        db.commit()
        scan_runner.execute_scan(scan.id, db)
        return "seeded %s with scan %d" % (EMAIL, scan.id)


if __name__ == "__main__":
    print(seed())
