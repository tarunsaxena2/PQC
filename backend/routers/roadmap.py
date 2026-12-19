"""GET /scans/{id}/roadmap - findings in migration order (Week 4, Day 1)."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import analysis_view, models
from ..db import get_db
from ..deps import get_current_user
from ..schemas.week4 import Roadmap

router = APIRouter(tags=["roadmap"], dependencies=[Depends(get_current_user)])


def own_scan(db, user, scan_id):
    return db.scalar(select(models.Scan).join(models.Project)
                     .where(models.Scan.id == scan_id, models.Project.owner_id == user.id))


@router.get("/scans/{scan_id}/roadmap", response_model=Roadmap)
def get_roadmap(scan_id: int,
                sensitivity: float = Query(0.5, ge=0, le=1, description="how sensitive the data is, 0 to 1"),
                shelf_life_years: float = Query(10, ge=0, le=100, description="X in Mosca's inequality"),
                migration_years: float = Query(3, ge=0, le=100, description="Y in Mosca's inequality"),
                years_to_crqc: float = Query(15, ge=0, le=100, description="Z in Mosca's inequality"),
                user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Phases: 0 fix now (classically weak), 1 public-key encryption and key exchange (harvest-now-decrypt-later),
    2 signatures, 3 symmetric and hashes. The NIST milestones carry a `verified` flag: check them before quoting."""
    scan = own_scan(db, user, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    if scan.status != "done":
        raise HTTPException(status_code=409, detail="the scan is %s; the roadmap is ready when it is done" % scan.status)
    params = analysis_view.make_params(sensitivity, shelf_life_years, migration_years, years_to_crqc)
    analysis, params = analysis_view.build_analysis(db, scan, params)
    return analysis_view.roadmap(scan.id, analysis, params)
