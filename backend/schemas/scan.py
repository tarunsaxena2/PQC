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
    created_at: datetime
    total_findings: Optional[int] = None
    risk_score: Optional[float] = Field(None, ge=0, le=100, description="project score, used on the History page")
