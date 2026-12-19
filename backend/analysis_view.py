"""
analysis_view.py - builds the engine's analysis (phases, CBOM, exports) from a stored scan. No web framework in here.

The engine modules (pqcweb.analysis, exports) import their siblings as top-level modules, so src/ is put on sys.path.
Nothing is stored for the roadmap or the reports: they are computed from the finding rows each time, so they always
match the findings table.
"""
import json
import os
import sys

from sqlalchemy import select

from . import models
from .nist_timeline import all_verified, timeline

_SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import risk as risk_mod  # noqa: E402
from pqcweb import analysis as A  # noqa: E402

TOP_N = 10
PHASE_CAP = 200          # items sent per phase; the count is always the full number


def project_name(db, scan):
    project = db.get(models.Project, scan.project_id)
    return project.name if project else "project-%d" % scan.project_id


def raw_findings(db, scan):
    rows = db.scalars(select(models.FindingRow).where(models.FindingRow.scan_id == scan.id)
                      .order_by(models.FindingRow.id)).all()
    name = project_name(db, scan)
    return [{
        "project": name, "finding_id": r.id, "file": r.file, "line": r.line, "primitive": r.algo,
        "pattern_id": r.rule_id, "usage_purpose": r.usage_purpose or "unknown", "key_size": r.key_size,
        "key_size_source": r.key_size_source, "confidence": r.confidence or "", "language": r.language or "",
        "flags": json.loads(r.flags or "[]"), "snippet": r.snippet or "",
    } for r in rows]


def make_params(sensitivity=0.5, shelf_life_years=10, migration_years=3, years_to_crqc=15):
    return risk_mod.RiskParams(sensitivity=sensitivity, shelf_life_years=shelf_life_years,
                               migration_years=migration_years, years_to_crqc=years_to_crqc)


def build_analysis(db, scan, params=None):
    return A.analyse(raw_findings(db, scan), params), params or risk_mod.RiskParams()


def _item(m):
    label = A.PHASES[m["phase"]][0]
    return {"finding_id": m.get("finding_id"), "file": m["file"], "line": int(m["line"]), "algo": m.get("primitive") or "unknown",
            "purpose": m.get("usage_purpose"), "risk": m["risk_score"], "severity": m["risk_band"], "phase": m["phase"],
            "phase_label": label, "why": m.get("phase_reason") or "", "recommendation": m.get("recommendation") or ""}


def roadmap(scan_id, analysis, params):
    mapped = sorted(analysis["mapped"], key=lambda m: (-m["risk_score"], m["file"], m["line"]))
    phases = []
    for p, (label, reason) in A.PHASES.items():
        group = [m for m in mapped if m["phase"] == p]
        phases.append({"phase": p, "label": label, "reason": reason, "count": len(group),
                       "items": [_item(m) for m in group[:PHASE_CAP]], "truncated": len(group) > PHASE_CAP})
    return {
        "scan_id": scan_id, "total": len(mapped), "bands": A.band_counts(mapped),
        "assumptions": {"sensitivity": params.sensitivity, "shelf_life_years": params.shelf_life_years,
                        "migration_years": params.migration_years, "years_to_crqc": params.years_to_crqc},
        "mosca": A.mosca(params), "top": [_item(m) for m in mapped[:TOP_N]], "phases": phases,
        "nist_timeline": timeline(), "nist_all_verified": all_verified(),
    }


def cbom_json_text(analysis, label, params):
    import exports as X
    return X.cyclonedx_json(analysis, label, params)


def pdf_bytes(analysis, label, params):
    import exports as X
    return X.report_pdf(analysis, label, params)
