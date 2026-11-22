"""
Scan endpoints.

Day 3: uploading a ZIP creates a real scan row (status "queued") and extracts the code safely;
GET /scans/{id} reads the row. Day 4 runs the scan in the background and moves the status along.
GET /scans/{id}/findings still returns mock data until Day 5.
"""
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import mock_data, models, uploads
from ..db import get_db
from ..deps import get_current_user
from ..schemas import FindingList, Scan, Severity

router = APIRouter(tags=["scans"], dependencies=[Depends(get_current_user)])


def _own_project(db, user, project_id):
    return db.scalar(select(models.Project).where(models.Project.id == project_id,
                                                  models.Project.owner_id == user.id))


@router.post("/projects/{project_id}/scans", response_model=Scan, status_code=status.HTTP_202_ACCEPTED)
def create_scan(project_id: int, file: UploadFile = File(...),
                user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Upload a ZIP of the project. Returns the new scan with status `queued`.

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
    return scan


@router.get("/scans/{scan_id}", response_model=Scan)
def get_scan(scan_id: int, user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Polled every 2 seconds by the New Scan page."""
    scan = db.scalar(select(models.Scan).join(models.Project)
                     .where(models.Scan.id == scan_id, models.Project.owner_id == user.id))
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return scan


@router.get("/scans/{scan_id}/findings", response_model=FindingList)
def list_findings(scan_id: int,
                  severity: Optional[Severity] = Query(None),
                  file: Optional[str] = Query(None, description="substring of the file path")):
    """MOCK until Day 5."""
    if scan_id != mock_data.SCAN["id"]:
        raise HTTPException(status_code=404, detail="scan not found")
    items = mock_data.FINDINGS
    if severity is not None:
        items = [f for f in items if f["severity"] == severity.value]
    if file:
        items = [f for f in items if file.lower() in f["file"].lower()]
    return {"items": items, "total": len(items)}
