"""Pydantic models = the API contract. /docs is generated from these."""
from .auth import LoginRequest, SignupRequest, TokenResponse, UserOut
from .finding import (CodeContext, ChainStep, Finding, FindingDetail, FindingList,
                      FINDING_CONTRACT_FIELDS, Severity)
from .migrate import MigrateRequest, MigrationOut, MigrationPlan, PatchItem, PlanSummary, Suggestion
from .project import Project, ProjectCreate
from .scan import Scan, ScanStatus, ScanSummary

__all__ = [
    "LoginRequest", "SignupRequest", "TokenResponse", "UserOut",
    "CodeContext", "ChainStep", "Finding", "FindingDetail", "FindingList",
    "FINDING_CONTRACT_FIELDS", "Severity",
    "Project", "ProjectCreate", "Scan", "ScanStatus", "ScanSummary",
    "MigrateRequest", "MigrationOut", "MigrationPlan", "PatchItem", "PlanSummary", "Suggestion",
]
