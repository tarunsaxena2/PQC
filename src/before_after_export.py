"""before_after_export.py - CSV and PDF downloads for the Advisor and Before/After pages (Week 3, Day 4).

    before_after_rows(ba)  /  before_after_csv(ba)  /  before_after_pdf(ba)
    advisor_rows(advice)       /  advisor_csv(advice)       /  advisor_pdf(advice)

`ba` is the content of outputs/risk_before_after.json (src/risk_before_after.py); `advice` is {project key: pqc_advisor.advise_project(key)}.
CSV: CRLF lines and a byte order mark (Excel reads it), and a cell that starts with = + - @ is written as text, never
as a formula. PDF: reportlab, every text is XML-escaped before it goes into a Paragraph.
Every export names the weights version and says the score is a heuristic, not a probability.
"""
from __future__ import annotations

import csv
import datetime
import io
import re
from xml.sax.saxutils import escape

TOOL_NAME = "PQC Migration Advisor, Phase 2"
HEURISTIC = "A heuristic score from stated weights and assumptions, not a probability."
_NUMBER = re.compile(r"[+-]?\d+(?:\.\d+)?$")

BEFORE_AFTER_COLUMNS = ("project", "layer", "replacement", "before_quantum", "before_classical", "before_overall",
                        "before_band", "after_quantum", "after_classical", "after_overall", "after_band", "drop",
                        "weights_version", "assumptions", "code")
ADVISOR_COLUMNS = ("project", "layer", "status", "current", "technique", "parameter_set", "standard", "priority",
                   "sizes_bytes", "reason")


def csv_safe(value):
    """A cell a spreadsheet shows as text. Numbers stay numbers."""
    if value is None:
        return ""
    if isinstance(value, (bool, int, float)):
        return str(value)
    text = str(value)
    if text.lstrip()[:1] in ("=", "+", "-", "@", "\t", "\r") and not _NUMBER.match(text.strip()):
        return "'" + text
    return text


def _csv_bytes(rows, columns) -> bytes:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow([csv_safe(row.get(c)) for c in columns])
    return ("\ufeff" + out.getvalue()).encode("utf-8")


def _assumption_text(a: dict) -> str:
    return "X=%s Y=%s Z=%s (%s)" % (a.get("X"), a.get("Y"), a.get("Z"), a.get("status", ""))


# ---------------------------------------------------------------------------------- before / after
# Input: the result of src/risk_before_after.py (outputs/risk_before_after.json). This module only formats it; it
# never scores anything, so there is one formula (src/risk_score.py) and one source of numbers.
def _r(value):
    return None if value is None else round(float(value), 1)


def before_after_rows(ba: dict) -> list:
    rows = []
    version, assumed = ba.get("weights_version"), _assumption_text(ba.get("assumptions", {}))
    for proj in ba["projects"]:
        base = {"project": proj["project"], "weights_version": version, "assumptions": assumed,
                "code": (ba.get("code") or {}).get("commit")}
        for name, lay in proj["layers"].items():
            b, a = lay["before"], lay["after"]
            rows.append({**base, "layer": name, "replacement": lay["replacement"],
                         "before_quantum": _r(b["quantum"]), "before_classical": _r(b["classical"]),
                         "before_overall": _r(b["overall"]), "before_band": b["band"],
                         "after_quantum": _r(a["quantum"]), "after_classical": _r(a["classical"]),
                         "after_overall": _r(a["overall"]), "after_band": a["band"], "drop": _r(lay["drop"])})
        b, a = proj["before"], proj["after"]
        rows.append({**base, "layer": "PROJECT", "replacement": "",
                     "before_quantum": _r(b["quantum"]), "before_classical": _r(b["classical"]),
                     "before_overall": _r(b["overall"]), "before_band": b["band"],
                     "after_quantum": _r(a["quantum"]), "after_classical": _r(a["classical"]),
                     "after_overall": _r(a["overall"]), "after_band": a["band"], "drop": _r(proj["drop"])})
    return rows


def before_after_csv(ba: dict) -> bytes:
    return _csv_bytes(before_after_rows(ba), BEFORE_AFTER_COLUMNS)


# ---------------------------------------------------------------------------------- advisor
def advisor_rows(advice: dict) -> list:
    rows = []
    for key, layers in advice.items():
        for layer, e in layers.items():
            sizes = "; ".join("%s: %s" % (name, ", ".join("%s=%s" % kv for kv in vals.items() if kv[0] != "measured" and isinstance(kv[1], int)))
                              for name, vals in e.get("sizes", {}).items())
            rows.append({"project": key, "layer": layer, "status": e.get("status"), "current": e.get("current"),
                         "technique": e.get("technique"), "parameter_set": e.get("parameter_set") or "",
                         "standard": e.get("standard"), "priority": e.get("priority"), "sizes_bytes": sizes,
                         "reason": e.get("reason")})
    return rows


def advisor_csv(advice: dict) -> bytes:
    return _csv_bytes(advisor_rows(advice), ADVISOR_COLUMNS)


# ---------------------------------------------------------------------------------- PDF
def _pdf_text(value, limit=None) -> str:
    text = "" if value is None else str(value)
    text = "".join(ch if ch in "\n\t" or ord(ch) >= 32 else " " for ch in text)
    text = text.encode("cp1252", "replace").decode("cp1252")
    return text[:limit - 3].rstrip() + "..." if limit and len(text) > limit else text


def _doc(title, sections, generated=None) -> bytes:
    """sections: [(heading, [paragraph, ...], table or None)]; table = list of rows (first row is the header)."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    base = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=base["BodyText"], fontName="Helvetica", fontSize=9.5, leading=13)
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10)
    cell = ParagraphStyle("cell", parent=body, fontSize=7.5, leading=9)
    head = ParagraphStyle("head", parent=cell, fontName="Helvetica-Bold", textColor=colors.white)
    h1 = ParagraphStyle("h1", parent=base["Title"], fontName="Helvetica-Bold", fontSize=18, leading=22, alignment=0)
    h2 = ParagraphStyle("h2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=12, leading=15, spaceBefore=10, spaceAfter=4)

    def P(text, style=body):
        return Paragraph(escape(_pdf_text(text)), style)

    story = [P(title, h1), P("%s  |  generated %s" % (TOOL_NAME, generated or datetime.date.today().isoformat()), small), Spacer(1, 6)]
    for heading, paras, table in sections:
        story.append(P(heading, h2))
        for text in paras:
            story += [P(text), Spacer(1, 3)]
        if table:
            width = 25.5 * cm / len(table[0])
            data = [[P(c, head) for c in table[0]]] + [[P(c, cell) for c in row] for row in table[1:]]
            t = Table(data, colWidths=[width] * len(table[0]), repeatRows=1)
            t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#37474f")),
                                   ("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
            story += [t, Spacer(1, 6)]
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=1.5 * cm, rightMargin=1.5 * cm, topMargin=1.5 * cm,
                      bottomMargin=1.5 * cm, title=_pdf_text(title), author=TOOL_NAME).build(story)
    return buf.getvalue()


def before_after_pdf(ba: dict, generated=None) -> bytes:
    sections = [("Method", [HEURISTIC,
                            "Weights %s. Assumptions: %s." % (ba.get("weights_version"), _assumption_text(ba.get("assumptions", {}))),
                            ba.get("label", "")], None)]
    for proj in ba["projects"]:
        table = [["Layer", "Before (Q / C / overall, band)", "After (Q / C / overall, band)", "Drop", "Replaced by"]]
        for name, lay in proj["layers"].items():
            b, a = lay["before"], lay["after"]
            table.append([name, "%s / %s / %s, %s" % (_r(b["quantum"]), _r(b["classical"]), _r(b["overall"]), b["band"]),
                          "%s / %s / %s, %s" % (_r(a["quantum"]), _r(a["classical"]), _r(a["overall"]), a["band"]),
                          _r(lay["drop"]), lay["replacement"]])
        pb, pa = proj["before"], proj["after"]
        paras = ["Project total: %s (%s) before, %s (%s) after, a drop of %s points."
                 % (_r(pb["overall"]), pb["band"], _r(pa["overall"]), pa["band"], _r(proj["drop"]))]
        if proj.get("partial"):
            paras.append("Partial: some layers were not scored, so they are left out of both totals.")
        sections.append((proj["project"], paras, table))
    return _doc("Risk score before and after migration", sections, generated)


def advisor_pdf(advice: dict, sizes_table: list | None = None, generated=None) -> bytes:
    sections = [("Method", ["Recommendations come from data/pqc_recommendations.json; sizes are in bytes and were checked against "
                            "FIPS 203 and FIPS 204. kyber-py is a reference implementation, not hardened: production use needs "
                            "liboqs-python."], None)]
    for key, layers in advice.items():
        table = [["Layer", "Status", "Replace with", "Parameter set", "Standard", "Reason"]]
        for layer, e in layers.items():
            table.append([layer, e.get("status"), e.get("technique"), e.get("parameter_set") or "-", e.get("standard"), e.get("reason")])
        sections.append((key + " project", [], table))
    if sizes_table:
        sections.append(("Sizes in bytes", [], sizes_table))
    return _doc("PQC advisor results", sections, generated)
