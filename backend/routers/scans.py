"""Scan endpoints. Login required (Day 2); data is still MOCK. Upload = Day 3, background task = Day 4, findings = Day 5."""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from .. import mock_data
from ..deps import get_current_user
from ..schemas import FindingList, Scan, Severity

router = APIRouter(tags=["scans"], dependencies=[Depends(get_current_user)])


@router.post("/projects/{project_id}/scans", response_model=Scan, status_code=status.HTTP_202_ACCEPTED)
def create_scan(project_id: int):
    """Day 3: takes a multipart ZIP upload. Returns the new scan with status=queued."""
    return {**mock_data.SCAN, "project_id": project_id, "status": "queued", "progress": 0,
            "total_findings": None, "risk_score": None}


@router.get("/scans/{scan_id}", response_model=Scan)
def get_scan(scan_id: int):
    """Polled every 2 seconds by the New Scan page."""
    if scan_id != mock_data.SCAN["id"]:
        raise HTTPException(status_code=404, detail="scan not found")
    return mock_data.SCAN


@router.get("/scans/{scan_id}/findings", response_model=FindingList)
def list_findings(scan_id: int,
                  severity: Optional[Severity] = Query(None),
                  file: Optional[str] = Query(None, description="substring of the file path")):
    if scan_id != mock_data.SCAN["id"]:
        raise HTTPException(status_code=404, detail="scan not found")
    items = mock_data.FINDINGS
    if severity is not None:
        items = [f for f in items if f["severity"] == severity.value]
    if file:
        items = [f for f in items if file.lower() in f["file"].lower()]
    return {"items": items, "total": len(items)}
