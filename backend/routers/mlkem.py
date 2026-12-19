"""POST /mlkem/demo - one live ML-KEM round (Week 4, Day 2). Educational, not production: pure Python, not constant-time.
Secrets are never returned in full, only a short hex preview (src/mlkem/demo.py)."""
from fastapi import APIRouter, Depends, HTTPException

from ..deps import get_current_user
from ..schemas.week4 import MlkemDemoRequest
from src.mlkem import PARAMS, mlkem_demo

router = APIRouter(tags=["mlkem"], dependencies=[Depends(get_current_user)])


@router.post("/mlkem/demo")
def run_demo(body: MlkemDemoRequest = MlkemDemoRequest()):
    params = PARAMS.get(body.param_set)
    if params is None:
        raise HTTPException(status_code=422, detail="param_set must be one of: " + ", ".join(sorted(PARAMS)))
    return mlkem_demo(params)
