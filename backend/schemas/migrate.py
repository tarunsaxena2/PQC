"""The migrate API (Week 3): the dry-run plan, the apply request and the migration status."""
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class Suggestion(BaseModel):
    line: int
    text: str
    kind: str = Field("review", description="review | left-alone")


class PatchItem(BaseModel):
    id: str = Field(..., description='"<file>#<level>", the id to send in `accept`')
    file: str
    level: str = Field(..., description="A safe auto-patch | B protocol change (hybrid KEM) | C suggestion only")
    level_name: str
    title: str
    applicable: bool = Field(..., description="false for level C: it is never applied")
    default_selected: bool = Field(..., description="the page ticks level A by default")
    diff: str = Field("", description="unified diff (empty for level C)")
    before: Optional[str] = Field(None, description="the file before (omitted for large files and level C)")
    after: Optional[str] = Field(None, description="the file after")
    lines: List[int] = []
    notes: List[str] = []
    added_files: List[str] = Field([], description="new files the patch adds, e.g. the pqc_hybrid.py helper")
    suggestions: List[Suggestion] = []
    finding_ids: List[int] = []


class PlanSummary(BaseModel):
    files: int
    A: int
    B: int
    C: int
    applicable: int


class MigrationPlan(BaseModel):
    scan_id: int
    dry_run: bool = True
    items: List[PatchItem]
    summary: PlanSummary
    notices: List[str] = Field([], description="things that limit the plan, e.g. Level A unavailable without libcst")


class MigrateRequest(BaseModel):
    accept: List[str] = Field([], description="item ids to apply (level A or B only)")
    run_tests: bool = Field(True, description="run the project's own tests before and after, and roll back if they break")


class MigrationOut(BaseModel):
    id: int
    scan_id: int
    new_scan_id: Optional[int] = None
    status: str = Field(..., description="queued, applying, testing, rescanning, done, rolled_back or failed")
    reason: Optional[str] = None
    warnings: List[str] = []
    items: List[Dict[str, Any]] = Field([], description="per item: id, status applied|skipped, reason")
    tests: Dict[str, Any] = Field({}, description="baseline and patched test runs")
    changed_files: List[str] = []
    added_files: List[str] = []
    risk_before: Optional[float] = None
    risk_after: Optional[float] = None
    download_url: Optional[str] = Field(None, description="set when the patched ZIP is ready")
    created_at: datetime
    finished_at: Optional[datetime] = None
