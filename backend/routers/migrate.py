"""
Migrate endpoints (Week 3).

POST /scans/{id}/migrate?dry_run=true     the plan: one item per (file, level) with a unified diff. Writes nothing. (default)
POST /scans/{id}/migrate?dry_run=false    body {"accept": [item ids], "run_tests": true}: apply to a COPY in the background (202)
GET  /migrations/{id}                     status, per-item results, test runs, risk before and after (polled)
GET  /migrations/{id}/download            the patched ZIP (when done)
GET  /scans/{id}/migrations               the migrations of a scan, newest first
GET  /projects/{id}/scans                 the project's scans in time order, with the risk score (the History page)

Level C items are suggestions and are refused if sent in `accept`. The upload is never overwritten.
"""
import json
import os
import re
from typing import List, Optional, Union

from fastapi import APIRouter, BackgroundTasks, Body, Depends, HTTPException, Query, Response
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import migration_runner, models, uploads
from ..db import get_db
from ..deps import get_current_user
from ..schemas import MigrateRequest, MigrationOut, MigrationPlan, ScanSummary

router = APIRouter(tags=["migrate"], dependencies=[Depends(get_current_user)])


def _own_scan(db, user, scan_id):
    return db.scalar(select(models.Scan).join(models.Project)
                     .where(models.Scan.id == scan_id, models.Project.owner_id == user.id))


def _own_migration(db, user, migration_id):
    return db.scalar(select(models.Migration).join(models.Scan, models.Migration.scan_id == models.Scan.id).join(models.Project)
                     .where(models.Migration.id == migration_id, models.Project.owner_id == user.id))


def build_plan(db, scan):
    from src.migrator.plan import build_plan as engine_plan, notices
    findings = migration_runner.findings_of(db, scan.id)
    items = engine_plan(uploads.source_dir(scan.id), findings)
    summary = {"files": len({i["file"] for i in items}), "A": 0, "B": 0, "C": 0, "applicable": 0}
    for i in items:
        summary[i["level"]] += 1
        summary["applicable"] += 1 if i["applicable"] else 0
    return {"scan_id": scan.id, "dry_run": True, "items": items, "summary": summary, "notices": notices()}


def migration_out(row):
    result = json.loads(row.result or "{}")
    ready = row.status == "done" and os.path.isfile(migration_runner.zip_path(row.scan_id, row.id))
    return {"id": row.id, "scan_id": row.scan_id, "new_scan_id": row.new_scan_id, "status": row.status, "reason": row.reason,
            "warnings": result.get("warnings", []), "items": result.get("items", []), "tests": result.get("tests", {}),
            "changed_files": result.get("changed_files", []), "added_files": result.get("added_files", []),
            "risk_before": row.risk_before, "risk_after": row.risk_after,
            "download_url": "/migrations/%d/download" % row.id if ready else None,
            "created_at": row.created_at, "finished_at": row.finished_at}


@router.post("/scans/{scan_id}/migrate", response_model=Union[MigrationPlan, MigrationOut])
def migrate(scan_id: int, response: Response, background: BackgroundTasks,
            dry_run: bool = Query(True, description="true (default): only return the plan and change nothing"),
            body: Optional[MigrateRequest] = Body(None),
            user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    scan = _own_scan(db, user, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    if scan.status != "done":
        raise HTTPException(status_code=409, detail="the scan is %s: wait until it is done" % scan.status)
    plan = build_plan(db, scan)
    if dry_run:
        return plan
    accept = (body.accept if body else [])
    if not accept:
        raise HTTPException(status_code=400, detail="choose at least one patch to apply (accept: [...])")
    by_id = {i["id"]: i for i in plan["items"]}
    unknown = [a for a in accept if a not in by_id]
    refused = [a for a in accept if a in by_id and not by_id[a]["applicable"]]
    if unknown:
        raise HTTPException(status_code=400, detail="unknown patch item(s): %s" % ", ".join(unknown))
    if refused:
        raise HTTPException(status_code=400, detail="level C items are suggestions and cannot be applied: %s" % ", ".join(refused))
    mig = models.Migration(scan_id=scan.id, selected=json.dumps(sorted(set(accept))), run_tests=bool(body.run_tests))
    db.add(mig)
    db.commit()
    db.refresh(mig)
    background.add_task(migration_runner.run_migration, mig.id)
    response.status_code = 202
    return migration_out(mig)


@router.get("/migrations/{migration_id}", response_model=MigrationOut)
def get_migration(migration_id: int, user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    row = _own_migration(db, user, migration_id)
    if row is None:
        raise HTTPException(status_code=404, detail="migration not found")
    return migration_out(row)


@router.get("/migrations/{migration_id}/download")
def download_patched_zip(migration_id: int, user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    row = _own_migration(db, user, migration_id)
    if row is None:
        raise HTTPException(status_code=404, detail="migration not found")
    path = migration_runner.zip_path(row.scan_id, row.id)
    if row.status != "done" or not os.path.isfile(path):
        raise HTTPException(status_code=409, detail="the patched ZIP is not available (status: %s)" % row.status)
    project = db.get(models.Scan, row.scan_id).project.name
    name = (re.sub(r"[^A-Za-z0-9._-]+", "_", project).strip("_") or "project") + "-patched.zip"
    return FileResponse(path, media_type="application/zip", filename=name)


@router.get("/scans/{scan_id}/migrations", response_model=List[MigrationOut])
def list_migrations(scan_id: int, user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    if _own_scan(db, user, scan_id) is None:
        raise HTTPException(status_code=404, detail="scan not found")
    rows = db.scalars(select(models.Migration).where(models.Migration.scan_id == scan_id).order_by(models.Migration.id.desc())).all()
    return [migration_out(r) for r in rows]


@router.get("/projects/{project_id}/scans", response_model=List[ScanSummary])
def project_history(project_id: int, user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    """All scans of a project, oldest first, for the risk-score chart. A scan made from patched code says where it came from."""
    project = db.scalar(select(models.Project).where(models.Project.id == project_id, models.Project.owner_id == user.id))
    if project is None:
        raise HTTPException(status_code=404, detail="project not found")
    scans = db.scalars(select(models.Scan).where(models.Scan.project_id == project_id).order_by(models.Scan.id)).all()
    ids = [s.id for s in scans]
    made_by = {m.new_scan_id: m for m in db.scalars(select(models.Migration).where(models.Migration.new_scan_id.in_(ids)))} if ids else {}
    out = []
    for s in scans:
        m = made_by.get(s.id)
        out.append({"id": s.id, "project_id": s.project_id, "status": s.status, "progress": s.progress, "error": s.error,
                    "warning": s.warning, "created_at": s.created_at, "total_findings": s.total_findings, "risk_score": s.risk_score,
                    "kind": "patched" if m else "upload", "parent_scan_id": m.scan_id if m else None, "migration_id": m.id if m else None})
    return out
