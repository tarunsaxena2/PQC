"""One finding with its full context. Login required (Day 2); data is MOCK; real data Week 2, Day 4."""
from fastapi import APIRouter, Depends, HTTPException

from .. import mock_data
from ..deps import get_current_user
from ..schemas import FindingDetail

router = APIRouter(prefix="/findings", tags=["findings"], dependencies=[Depends(get_current_user)])


@router.get("/{finding_id}", response_model=FindingDetail)
def get_finding(finding_id: int):
    if finding_id != mock_data.FINDING_DETAIL["id"]:
        raise HTTPException(status_code=404, detail="finding not found")
    return mock_data.FINDING_DETAIL
