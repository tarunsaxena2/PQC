"""
scan_runner.py - runs one scan in the background and records the result.

    run_scan(scan_id)            called by FastAPI BackgroundTasks after the upload (routers/scans.py)
    execute_scan(scan_id, db)    the same work with a session you pass in (used by the tests)
    fail_interrupted_scans(db)   at startup: scans left queued or running by a stopped server become failed

Status goes  queued -> running -> done  (or failed, with a message in `error`). `progress` (0-100) drives the
progress bar. The engine scan is one blocking call, so progress moves in fixed steps around it. A scan that hit
the engine's 60-second limit still finishes as `done`, with the engine's message in `warning` (partial results).

The extracted code is only READ, never run. It stays on disk after the scan because the migrate step (Week 3)
needs the original files. The scan uses the web filters from backend/scan_options.py (test folders and Python import lines are skipped).
The engine functions are the existing ones: scanner.scan (detectors),
scan_service.attach_context, and quantum_mapper + risk through engine_adapter.

Runs in the web server's own process, so a server restart loses a scan that was in progress; the startup
check above marks it failed instead of leaving it "running" forever. (One server process is assumed.)
"""
import json
import logging
import os

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import models, uploads
from .db import SessionLocal
from .engine_adapter import to_contract
from .scan_options import web_scan_options

log = logging.getLogger("uvicorn.error")

# data/risk_weights.json "project": 0.7 x worst + 0.3 x average (the engine's project rule, src/risk_score.py)
_FALLBACK_PROJECT_WEIGHTS = {"worst_layer": 0.7, "average_layers": 0.3}


def project_score(finding_scores):
    """One 0-100 number for the whole scan: 0.7 x the worst finding + 0.3 x the average finding.
    The weights are read from data/risk_weights.json. No findings means 0.0."""
    if not finding_scores:
        return 0.0
    try:
        from src import risk_score
        w = risk_score.load_weights()["project"]
    except Exception:                                   # weights file unreadable: use the documented values
        w = _FALLBACK_PROJECT_WEIGHTS
    worst = max(finding_scores)
    average = sum(finding_scores) / len(finding_scores)
    return round(w["worst_layer"] * worst + w["average_layers"] * average, 1)


def _set(db, scan, **fields):
    for key, value in fields.items():
        setattr(scan, key, value)
    db.commit()


def _short(exc):
    text = "%s: %s" % (type(exc).__name__, exc)
    return text if len(text) <= 300 else text[:297] + "..."


def execute_scan(scan_id, db: Session):
    """Do the work for one scan. Never raises: any problem becomes status 'failed'."""
    scan = db.get(models.Scan, scan_id)
    if scan is None:
        return
    try:
        _set(db, scan, status="running", progress=5, error=None, warning=None)
        root = uploads.source_dir(scan_id)
        if not os.path.isdir(root):
            raise FileNotFoundError("the uploaded code is missing on the server")

        from src.scan_service import attach_context
        from src.scanner import scan as run_engine

        _set(db, scan, progress=15)
        result = run_engine(root, web_scan_options())
        _set(db, scan, progress=60)
        attach_context(result.findings, root)
        _set(db, scan, progress=80)

        rows, scores = [], []
        for raw in result.findings:
            item = to_contract(raw, scan_id=scan_id)
            scores.append(item["risk"])
            rows.append(models.FindingRow(
                scan_id=scan_id, file=item["file"], line=item["line"], algo=item["algo"], risk=item["risk"],
                hndl_flag=item["hndl_flag"], rule_id=item["rule_id"], severity=item["severity"],
                language=item["language"], usage_purpose=item["usage_purpose"], confidence=item["confidence"],
                key_size=item["key_size"], key_size_source=item["key_size_source"],
                flags=json.dumps(item["flags"]), snippet=item["snippet"]))

        warning = None
        if getattr(result, "timed_out", False):
            warning = (result.errors[-1] if result.errors else "The scan stopped early; results are partial.")
        db.add_all(rows)                                # findings and the final status commit together
        _set(db, scan, status="done", progress=100, total_findings=len(rows),
             risk_score=project_score(scores), warning=warning)
    except Exception as exc:                            # includes a crash inside a detector
        db.rollback()
        log.exception("scan %s failed", scan_id)
        scan = db.get(models.Scan, scan_id)
        if scan is not None:
            _set(db, scan, status="failed", error=_short(exc))


def run_scan(scan_id):
    """Background task entry point: opens its own session (the request's session is closed by then)."""
    db = SessionLocal()
    try:
        execute_scan(scan_id, db)
    finally:
        db.close()


def fail_interrupted_scans(db: Session):
    """Mark scans left queued or running (by a server that stopped) as failed. Returns how many."""
    stuck = db.scalars(select(models.Scan).where(models.Scan.status.in_(("queued", "running")))).all()
    for scan in stuck:
        scan.status = "failed"
        scan.error = "The server restarted before this scan finished. Upload the project again."
    db.commit()
    return len(stuck)
