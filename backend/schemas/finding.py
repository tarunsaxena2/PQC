"""
finding.py - the FROZEN findings JSON schema (Week 1, Day 1).

Six core fields are the contract the React pages are built against. Do not
rename or remove them. Adding an optional field is fine (like the engine's
src/finding.py rule).

    file       path relative to the scan root, forward slashes
    line       1-based line number
    algo       algorithm family from the engine's `primitive` (RSA, ECC, AES, SHA, ...)
    risk       0-100 risk score from src/risk.py
    hndl_flag  true when harvest-now-decrypt-later applies (public-key confidentiality)
    rule_id    detector rule from the engine's `pattern_id`
"""
from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field

# Frozen. tests/test_api_contract.py fails if this set changes.
FINDING_CONTRACT_FIELDS = ("file", "line", "algo", "risk", "hndl_flag", "rule_id")


class Severity(str, Enum):
    """Risk bands from src/risk.py: >=80 Critical, >=60 High, >=35 Medium, else Low."""
    critical = "Critical"
    high = "High"
    medium = "Medium"
    low = "Low"


class Finding(BaseModel):
    # --- frozen contract ---
    id: int
    scan_id: int
    file: str = Field(..., examples=["auth/keys.py"])
    line: int = Field(..., ge=1, examples=[12])
    algo: str = Field(..., examples=["RSA"])
    risk: float = Field(..., ge=0, le=100, examples=[86.4])
    hndl_flag: bool
    rule_id: str = Field(..., examples=["RSA-KEYGEN"])
    # --- optional extras (safe to add more) ---
    severity: Severity
    language: Optional[str] = None
    usage_purpose: Optional[str] = None
    confidence: Optional[str] = None
    key_size: Optional[int] = None
    key_size_source: Optional[str] = None
    flags: List[str] = []
    snippet: Optional[str] = None


class FindingList(BaseModel):
    items: List[Finding]
    total: int


class ChainStep(BaseModel):
    """One step of the source-sink chain on the detail page (filled in Week 2, Day 4)."""
    kind: str = Field(..., examples=["source", "sink"], description="where the key is made / where it is used")
    file: str
    line: int = Field(..., ge=1)
    note: Optional[str] = None


class CodeContext(BaseModel):
    start_line: int = Field(..., ge=1)
    lines: List[str]
    highlight_line: int = Field(..., ge=1)


class FindingDetail(Finding):
    chain: List[ChainStep] = []
    context: Optional[CodeContext] = None
    recommendation: Optional[str] = Field(None, examples=["ML-KEM-768 (FIPS 203) with AES-256-GCM"])
