"""
scan_service.py - the logic behind the Scan page (Solo plan, Day 5).

No Streamlit in here, so it can be tested without a browser and reused by the
later pages. Functions:

    scan_folder(path)          scan a local folder or file
    scan_zip(data)             safely extract an uploaded zip, then scan it
    findings_rows(findings)    findings as flat rows for a table
    summarize(result)          counts shown above the table
"""
import os
import tempfile
from collections import Counter

try:
    from scanner import scan, ScanResult
    from ingest import safe_extract_zip, IngestError, Limits
except ImportError:
    from src.scanner import scan, ScanResult
    from src.ingest import safe_extract_zip, IngestError, Limits

TABLE_COLUMNS = ("file", "line", "language", "primitive", "key_size",
                 "key_size_source", "confidence", "pattern_id", "snippet")


def scan_folder(path):
    """Scan a local folder/file. Never raises: problems go into result.errors."""
    path = os.path.expanduser(str(path).strip().strip('"'))
    if not path or not os.path.exists(path):
        res = ScanResult(findings=[])
        res.errors.append("Path not found: " + (path or "(empty)"))
        return res
    return scan(path)


def scan_zip(data, limits=None):
    """Extract an uploaded zip into a temp folder, scan it, delete the folder.

    Raises IngestError when the archive is rejected (zip-slip, bomb, ...).
    """
    with tempfile.TemporaryDirectory(prefix="pqc_scan_") as tmp:
        safe_extract_zip(data, tmp, limits or Limits())
        res = scan(tmp)
    return res


def findings_rows(findings):
    """One flat dict per finding, columns in TABLE_COLUMNS order."""
    rows = []
    for f in findings:
        row = {c: f.get(c) for c in TABLE_COLUMNS}
        row["snippet"] = (row["snippet"] or "")[:120]
        rows.append(row)
    return rows


def summarize(result):
    """Numbers for the summary strip above the findings table."""
    f = result.findings
    return {
        "findings": len(f),
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "seconds": result.seconds,
        "by_primitive": dict(Counter(x["primitive"] for x in f)),
        "by_language": dict(Counter(x["language"] for x in f)),
        "unknown_size": sum(1 for x in f if x.get("key_size") is None),
        "errors": list(result.errors),
    }
