"""One finding: the stored fields, the code around it and the source-to-sink chain (Week 2, Day 4)."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import finding_context, finding_views, models, uploads
from ..db import get_db
from ..deps import get_current_user
from ..schemas import FindingDetail

router = APIRouter(prefix="/findings", tags=["findings"], dependencies=[Depends(get_current_user)])


@router.get("/{finding_id}", response_model=FindingDetail)
def get_finding(finding_id: int, user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    row = db.scalar(select(models.FindingRow)
                    .join(models.Scan, models.FindingRow.scan_id == models.Scan.id)
                    .join(models.Project, models.Scan.project_id == models.Project.id)
                    .where(models.FindingRow.id == finding_id, models.Project.owner_id == user.id))
    if row is None:                                   # someone else's finding looks the same as a missing one
        raise HTTPException(status_code=404, detail="finding not found")
    detail = finding_views.to_finding(row)
    same_file = [finding_views.to_finding(r) for r in db.scalars(
        select(models.FindingRow).where(models.FindingRow.scan_id == row.scan_id, models.FindingRow.file == row.file))]
    detail["chain"] = finding_context.build_chain(detail, same_file)
    detail["context"] = finding_context.read_context(uploads.source_dir(row.scan_id), row.file, row.line)
    detail["recommendation"] = finding_views.recommendation(row)
    return detail
