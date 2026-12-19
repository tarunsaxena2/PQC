"""Pydantic models for the Week 4 endpoints: roadmap, reports and the ML-KEM demo."""
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class RoadmapItem(BaseModel):
    finding_id: Optional[int] = None
    file: str
    line: int
    algo: str
    purpose: Optional[str] = None
    risk: float
    severity: str
    phase: int
    phase_label: str
    why: str = Field("", description="why the finding is in this phase")
    recommendation: str = ""


class RoadmapPhase(BaseModel):
    phase: int
    label: str
    reason: str
    count: int
    items: List[RoadmapItem]
    truncated: bool = False


class NistMilestone(BaseModel):
    id: str
    date: Optional[str] = None
    status: str
    title: str
    detail: str
    source: str
    verified: bool = False
    checked_on: Optional[str] = None


class Roadmap(BaseModel):
    scan_id: int
    total: int
    bands: Dict[str, int]
    assumptions: Dict[str, Any]
    mosca: Dict[str, Any]
    top: List[RoadmapItem]
    phases: List[RoadmapPhase]
    nist_timeline: List[NistMilestone]
    nist_all_verified: bool


class MlkemDemoRequest(BaseModel):
    param_set: str = Field("ML-KEM-768", description="ML-KEM-512, ML-KEM-768 or ML-KEM-1024")
