"""
models.py - database tables: users, projects, scans, findings, migrations.

Timestamps are naive UTC. A finding row mirrors the frozen API contract (schemas/finding.py);
`flags` is stored as a JSON string.
"""
from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(100))        # bcrypt, never the password
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)

    projects: Mapped[List["Project"]] = relationship(back_populates="owner", cascade="all, delete-orphan")


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)

    owner: Mapped["User"] = relationship(back_populates="projects")
    scans: Mapped[List["Scan"]] = relationship(back_populates="project", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"), index=True)
    status: Mapped[str] = mapped_column(String(10), default="queued")      # queued, running, done, failed
    progress: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    warning: Mapped[Optional[str]] = mapped_column(Text, nullable=True)       # e.g. partial scan (time limit)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    total_findings: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    risk_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    project: Mapped["Project"] = relationship(back_populates="scans")
    findings: Mapped[List["FindingRow"]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class FindingRow(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    # frozen contract
    file: Mapped[str] = mapped_column(String(500))
    line: Mapped[int] = mapped_column(Integer)
    algo: Mapped[str] = mapped_column(String(50))
    risk: Mapped[float] = mapped_column(Float)
    hndl_flag: Mapped[bool] = mapped_column(Boolean, default=False)
    rule_id: Mapped[str] = mapped_column(String(100))
    severity: Mapped[str] = mapped_column(String(10))
    # optional extras
    language: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    usage_purpose: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    confidence: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)
    key_size: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    key_size_source: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    flags: Mapped[str] = mapped_column(Text, default="[]")                 # JSON list of strings
    snippet: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    scan: Mapped["Scan"] = relationship(back_populates="findings")


class Migration(Base):
    """One "apply patches" request on a scan (Week 3). Its progress is polled like a scan's.

    status: queued, applying, testing, rescanning, done, rolled_back, failed.
    The patched copy and its ZIP live in uploads/scan_<id>/migrations/<migration id>/; the upload itself is never changed.
    A new table: databases made before Week 3 get it automatically (create_all), no column of an old table changed."""
    __tablename__ = "migrations"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)             # the scan the patches came from
    new_scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id"), nullable=True)   # the re-scan of the patched copy
    status: Mapped[str] = mapped_column(String(12), default="queued")
    selected: Mapped[str] = mapped_column(Text, default="[]")           # JSON list of accepted item ids
    run_tests: Mapped[bool] = mapped_column(Boolean, default=True)
    result: Mapped[str] = mapped_column(Text, default="{}")             # JSON: per-item results, warnings, tests, files
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # why it was rolled back or failed
    risk_before: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    risk_after: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)


class StegoRun(Base):
    """One Stego Lab action (hide, decrypt or compare): numbers only, never keys, passphrases or messages."""
    __tablename__ = "stego_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    kind: Mapped[str] = mapped_column(String(10))                       # hide | decrypt | compare
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    level: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    mode: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    backend: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)   # liboqs or "not liboqs"
    ok: Mapped[bool] = mapped_column(Boolean, default=True)
    psnr: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    ber: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    note: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
