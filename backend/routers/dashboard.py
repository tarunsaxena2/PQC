"""
GET /dashboard - the home page: one summary of the signed-in user's projects and scans.

Everything is computed from the stored rows; nothing new is stored. The findings numbers describe the newest FINISHED scan of
each project (an older or running scan would double count or show half a result).
"""
from collections import Counter, defaultdict

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import models
from ..db import get_db
from ..deps import get_current_user
from ..schemas.dashboard import Dashboard

router = APIRouter(tags=["dashboard"])

LEVELS = ("Critical", "High", "Medium", "Low")
HISTORY = 12
RECENT = 8
TOP = 8


def _point(scan):
    return {"id": scan.id, "created_at": scan.created_at, "status": scan.status,
            "total_findings": scan.total_findings, "risk_score": scan.risk_score}


@router.get("/dashboard", response_model=Dashboard)
def get_dashboard(user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    projects = db.scalars(select(models.Project).where(models.Project.owner_id == user.id).order_by(models.Project.id)).all()
    ids = [p.id for p in projects]
    scans = db.scalars(select(models.Scan).where(models.Scan.project_id.in_(ids)).order_by(models.Scan.id)).all() if ids else []
    by_project = defaultdict(list)
    for s in scans:
        by_project[s.project_id].append(s)

    latest_done = {pid: next((s for s in reversed(items) if s.status == "done"), None) for pid, items in by_project.items()}
    done_ids = [s.id for s in latest_done.values() if s is not None]

    severity_by_scan, algo_by_scan = defaultdict(Counter), defaultdict(Counter)
    if done_ids:
        for scan_id, level, n in db.execute(select(models.FindingRow.scan_id, models.FindingRow.severity, func.count())
                                            .where(models.FindingRow.scan_id.in_(done_ids)).group_by(models.FindingRow.scan_id, models.FindingRow.severity)):
            severity_by_scan[scan_id][level] = n
        for scan_id, algo, n in db.execute(select(models.FindingRow.scan_id, models.FindingRow.algo, func.count())
                                           .where(models.FindingRow.scan_id.in_(done_ids)).group_by(models.FindingRow.scan_id, models.FindingRow.algo)):
            algo_by_scan[scan_id][algo] = n

    cards, total_sev, total_algo, risks = [], Counter(), Counter(), []
    names = {p.id: p.name for p in projects}
    for p in projects:
        items = by_project.get(p.id, [])
        done = latest_done.get(p.id)
        sev = {lv: severity_by_scan[done.id].get(lv, 0) if done else 0 for lv in LEVELS}
        algos = dict(algo_by_scan[done.id].most_common()) if done else {}
        total_sev.update(sev)
        total_algo.update(algos)
        if done is not None and done.risk_score is not None:
            risks.append(done.risk_score)
        cards.append({
            "id": p.id, "name": p.name, "created_at": p.created_at, "scans_count": len(items),
            "latest_scan": _point(items[-1]) if items else None, "latest_done": _point(done) if done else None,
            "severity": sev, "algorithms": algos, "worst": next((lv for lv in LEVELS if sev[lv]), None),
            "history": [_point(s) for s in items if s.status == "done"][-HISTORY:],
        })

    top = []
    if done_ids:
        rows = db.execute(select(models.FindingRow, models.Scan.project_id).join(models.Scan, models.Scan.id == models.FindingRow.scan_id)
                          .where(models.FindingRow.scan_id.in_(done_ids)).order_by(models.FindingRow.risk.desc(), models.FindingRow.id).limit(TOP)).all()
        top = [{"id": f.id, "scan_id": f.scan_id, "project_id": pid, "project_name": names[pid], "file": f.file, "line": f.line,
                "algo": f.algo, "risk": f.risk, "severity": f.severity, "hndl_flag": bool(f.hndl_flag)} for f, pid in rows]

    recent = [dict(_point(s), project_id=s.project_id, project_name=names[s.project_id])
              for s in sorted(scans, key=lambda s: s.id, reverse=True)[:RECENT]]
    runs = db.scalars(select(models.StegoRun).where(models.StegoRun.user_id == user.id).order_by(models.StegoRun.id.desc())).all()
    psnrs = [r.psnr for r in runs if r.psnr is not None]
    bers = [r.ber for r in runs if r.ber is not None]
    stego = {"runs": len(runs), "hides": sum(r.kind == "hide" and r.ok for r in runs), "decrypts": sum(r.kind == "decrypt" and r.ok for r in runs),
             "compares": sum(r.kind == "compare" and r.ok for r in runs), "failed": sum(not r.ok for r in runs),
             "avg_psnr": round(sum(psnrs) / len(psnrs), 2) if psnrs else None, "best_ber": min(bers) if bers else None,
             "recent": [{"id": r.id, "kind": r.kind, "created_at": r.created_at, "level": r.level, "mode": r.mode, "backend": r.backend,
                         "ok": r.ok, "psnr": r.psnr, "ber": r.ber, "ms": r.ms} for r in runs[:6]]}
    return {
        "totals": {"projects": len(projects), "scans": len(scans), "findings": sum(total_sev.values()),
                   "critical": total_sev["Critical"], "high": total_sev["High"],
                   "avg_risk": round(sum(risks) / len(risks), 1) if risks else None},
        "projects": cards, "recent_scans": recent, "algorithms": dict(total_algo.most_common()),
        "severity": {lv: total_sev[lv] for lv in LEVELS}, "top_findings": top, "stego": stego,
    }
