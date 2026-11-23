"""
Scan endpoints.

Day 3: uploading a ZIP creates a real scan row (status "queued") and extracts the code safely.
Day 4: the scan then runs as a background task (backend/scan_runner.py) and GET /scans/{id} shows its status
and progress. Day 5: GET /scans/{id}/findings reads the stored findings (severity and file filters).
"""
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import finding_views, models, scan_runner, uploads
from ..db import get_db
from ..deps import get_current_user
from ..schemas import FindingList, Scan, Severity

router = APIRouter(tags=["scans"], dependencies=[Depends(get_current_user)])


def _own_project(db, user, project_id):
    return db.scalar(select(models.Project).where(models.Project.id == project_id,
                                                  models.Project.owner_id == user.id))


@router.post("/projects/{project_id}/scans", response_model=Scan, status_code=status.HTTP_202_ACCEPTED)
def create_scan(project_id: int, background_tasks: BackgroundTasks, file: UploadFile = File(...),
                user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Upload a ZIP of the project. Returns the new scan with status `queued`; the scan then runs in the
    background (queued, running, done or failed). Poll GET /scans/{id}.

    400: not a zip, empty, or unsafe (zip-slip, symlink, zip bomb, too many files). 413: too large."""
    project = _own_project(db, user, project_id)
    if project is None:                              # not yours looks the same as not existing
        raise HTTPException(status_code=404, detail="project not found")
    try:
        data = uploads.read_limited(file.file)
        scan = models.Scan(project_id=project.id, status="queued", progress=0)
        db.add(scan)
        db.flush()                                   # gives the scan its id, which names the folder
        uploads.save_and_extract(scan.id, data)
    except uploads.UploadRejected as exc:
        db.rollback()                                # a rejected upload leaves no scan row behind
        raise HTTPException(status_code=exc.status_code, detail=exc.message)
    try:
        db.commit()
    except Exception:
        db.rollback()
        uploads.remove_scan_files(scan.id)
        raise
    db.refresh(scan)
    background_tasks.add_task(scan_runner.run_scan, scan.id)
    return scan


def _own_scan(db, user, scan_id):
    """The scan, only if it belongs to one of the user's projects."""
    return db.scalar(select(models.Scan).join(models.Project)
                     .where(models.Scan.id == scan_id, models.Project.owner_id == user.id))


@router.get("/scans/{scan_id}", response_model=Scan)
def get_scan(scan_id: int, user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Polled every 2 seconds by the New Scan page."""
    scan = _own_scan(db, user, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return scan


@router.get("/scans/{scan_id}/findings", response_model=FindingList)
def list_findings(scan_id: int,
                  severity: Optional[Severity] = Query(None),
                  file: Optional[str] = Query(None, description="substring of the file path, any case"),
                  user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The scan's findings, riskiest first (then by file and line). Empty until the scan is done."""
    scan = _own_scan(db, user, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    stmt = select(models.FindingRow).where(models.FindingRow.scan_id == scan.id)
    if severity is not None:
        stmt = stmt.where(models.FindingRow.severity == severity.value)
    if file:
        stmt = stmt.where(models.FindingRow.file.ilike("%" + finding_views.like_escape(file) + "%", escape="\\"))
    stmt = stmt.order_by(models.FindingRow.risk.desc(), models.FindingRow.file, models.FindingRow.line,
                         models.FindingRow.id)
    rows = db.scalars(stmt).all()
    return {"items": [finding_views.to_finding(r) for r in rows], "total": len(rows)}
