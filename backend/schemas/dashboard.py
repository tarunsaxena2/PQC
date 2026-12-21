"""Pydantic models for GET /dashboard (the home page): one summary of everything the signed-in user owns."""
from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel


class DashboardTotals(BaseModel):
    projects: int
    scans: int
    findings: int = 0                  # in the latest finished scan of each project
    critical: int = 0
    high: int = 0
    avg_risk: Optional[float] = None   # mean risk score of those latest scans; None when there are none


class ScanPoint(BaseModel):
    id: int
    created_at: datetime
    status: str
    total_findings: Optional[int] = None
    risk_score: Optional[float] = None


class DashboardProject(BaseModel):
    id: int
    name: str
    created_at: datetime
    scans_count: int
    latest_scan: Optional[ScanPoint] = None          # the newest scan of any status
    latest_done: Optional[ScanPoint] = None          # the newest finished scan: the numbers below come from it
    severity: Dict[str, int]                         # Critical, High, Medium, Low
    algorithms: Dict[str, int]
    worst: Optional[str] = None                      # the most severe level present, for the card colour
    history: List[ScanPoint]                         # finished scans, oldest first, at most 12


class RecentScan(ScanPoint):
    project_id: int
    project_name: str


class TopFinding(BaseModel):
    id: int
    scan_id: int
    project_id: int
    project_name: str
    file: str
    line: int
    algo: str
    risk: float
    severity: str
    hndl_flag: bool


class StegoRecent(BaseModel):
    id: int
    kind: str
    created_at: datetime
    level: Optional[int] = None
    mode: Optional[str] = None
    backend: Optional[str] = None
    ok: bool
    psnr: Optional[float] = None
    ber: Optional[float] = None
    ms: Optional[float] = None


class StegoSummary(BaseModel):
    """Stego Lab numbers for the home page. Counts and measurements only: no keys, passphrases or messages."""
    runs: int
    hides: int
    decrypts: int
    compares: int
    failed: int
    avg_psnr: Optional[float] = None
    best_ber: Optional[float] = None       # the lowest bit error rate seen in a decrypt (0 means every embedded bit came back)
    recent: List[StegoRecent]


class Dashboard(BaseModel):
    totals: DashboardTotals
    projects: List[DashboardProject]
    recent_scans: List[RecentScan]
    algorithms: Dict[str, int]
    severity: Dict[str, int]
    top_findings: List[TopFinding]
    stego: StegoSummary
