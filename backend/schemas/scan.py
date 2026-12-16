from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class ScanStatus(str, Enum):
    queued = "queued"
    running = "running"
    done = "done"
    failed = "failed"


class Scan(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    status: ScanStatus
    progress: int = Field(0, ge=0, le=100, description="for the progress bar; polled every 2 s")
    error: Optional[str] = Field(None, description="clear message when status is failed")
    warning: Optional[str] = Field(None, description="set when status is done but the results are partial")
    created_at: datetime
    total_findings: Optional[int] = None
    risk_score: Optional[float] = Field(None, ge=0, le=100, description="project score, used on the History page")


class ScanSummary(Scan):
    """A scan in a project's history (Week 3). `kind` tells an upload from a re-scan of patched code."""
    kind: str = Field("upload", description='"upload" or "patched" (the re-scan after a migration)')
    parent_scan_id: Optional[int] = Field(None, description="for a patched scan: the scan whose patches were applied")
    migration_id: Optional[int] = None
