"""
Report downloads (Week 4, Day 2).

GET /scans/{id}/report/cbom   CycloneDX 1.6 JSON, one cryptographic-asset per algorithm (the CBOM)
GET /scans/{id}/report/pdf    the manager report: summary, top 10 risks, phased roadmap, limitations
The files are computed from the stored findings, so they always match the Findings page.
"""
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.orm import Session

from .. import analysis_view, models
from ..db import get_db
from ..deps import get_current_user
from .roadmap import own_scan

router = APIRouter(tags=["reports"], dependencies=[Depends(get_current_user)])


def _ready_scan(db, user, scan_id):
    scan = own_scan(db, user, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    if scan.status != "done":
        raise HTTPException(status_code=409, detail="the scan is %s; reports are ready when it is done" % scan.status)
    return scan


@router.get("/scans/{scan_id}/report/cbom")
def report_cbom(scan_id: int, user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    scan = _ready_scan(db, user, scan_id)
    analysis, params = analysis_view.build_analysis(db, scan)
    text = analysis_view.cbom_json_text(analysis, analysis_view.project_name(db, scan), params)
    return Response(content=text, media_type="application/json",
                    headers={"Content-Disposition": 'attachment; filename="cbom-scan-%d.json"' % scan.id})


@router.get("/scans/{scan_id}/report/pdf")
def report_pdf(scan_id: int, user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    scan = _ready_scan(db, user, scan_id)
    analysis, params = analysis_view.build_analysis(db, scan)
    data = analysis_view.pdf_bytes(analysis, analysis_view.project_name(db, scan), params)
    return Response(content=data, media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="pqc-report-scan-%d.pdf"' % scan.id})
