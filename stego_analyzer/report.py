"""report.py - the analyzer report: techniques, risk %, recommendation, CSV and PDF (Week 4, Day 3).

The risk % comes from the SAME engine and weights as the risk page (src/risk_score.py). The layer inputs are:
    RSA blocks       f1 = shor, modulus bits (exact with the public key, else every candidate size), f4 from the
                     padding hint, f6 = keyless (anyone can read both embedding mechanisms)
    ML-KEM hybrid    f1 = nist_pqc, f4 = aead_or_oaep, f6 = keyless (the same inputs as src/risk_before_after.py)
    plain text, unrecognised, nothing found: not scored (no cipher to score)
With no public key the modulus size is a list of candidates; the headline is the worst case and the range is shown.
A heuristic from stated weights and assumptions, not a probability. Quantum results are Aer simulator, toy size.
"""
from __future__ import annotations

import csv
import datetime
import io
import re
from xml.sax.saxutils import escape

from src import pqc_advisor as adv
from src import risk_score as rs
from stego_analyzer import estimate as est

SCHEMA_VERSION = 2
PREVIEW_CHARS = 160
MAX_TEXT_CHARS = 20000
LIMITS = [
    "Only the two embedding formats of this project are understood (LSB of the image project, XOR-LSB of the video "
    "project's embedder, both with a 32-bit length header and text payload). Anything else is reported as not recognised.",
    "A result of 'nothing recognised' does not prove an image is clean.",
    "The ML-KEM hybrid blob is recognised by size and entropy; its KEM ciphertext cannot be verified without the key.",
    "Without the public key the RSA modulus size is an estimate from the block width (a list of candidates).",
    "The risk % is a heuristic from stated weights and assumptions, not a probability.",
    "Quantum results are Aer simulator, toy size; larger sizes are estimates (2n + 3 logical qubits), not runs.",
    "Without the public key, RSA blocks with a modulus of 16 bits or less are read by a classical search for readable text (not a "
    "quantum result); short or non-English messages stay a best guess, and ML-KEM, AES and real-size RSA cannot be read without the key.",
]
_NUMBER = re.compile(r"[+-]?\d+(?:\.\d+)?$")


def _r(x):
    return None if x is None else round(float(x), 1)


# ----------------------------------------------------------------------------------------------- risk
def risk_for(ident: dict, assumptions: dict | None = None, w: dict | None = None) -> dict | None:
    """Score the identified cipher with src/risk_score.py. None when there is no cipher to score."""
    kind = ident["kind"]
    if kind not in ("rsa_blocks", "mlkem_hybrid"):
        return None
    w = w or rs.load_weights()
    a = assumptions or w["assumptions"]
    if kind == "mlkem_hybrid":
        cases = [("ML-KEM-768 + AES-256-GCM", {"f1_kind": "nist_pqc", "f4_level": "aead_or_oaep", "f6_kind": "keyless"})]
        basis = "inputs as in src/risk_before_after.py for the migrated layer"
    else:
        cands = ident["modulus_bits_candidates"]
        cases = [(f"RSA {b} bits", {"f1_kind": "shor", "modulus_bits": b, "f4_level": ident["f4_level"], "f6_kind": "keyless"})
                 for b in cands]
        basis = (("exact modulus from the public key" if ident["modulus_source"] == "public key"
                  else "exact modulus from the private key you gave") if ident.get("modulus")
                 else "estimate: scored over every candidate modulus size; the headline is the worst case")
    scored = [(name, inputs, rs.score_layer(inputs, a, w)) for name, inputs in cases]
    name, inputs, head = max(scored, key=lambda t: t[2]["overall"])
    z = rs.score_over_z(inputs, assumptions=a, w=w)
    overall = [s["overall"] for _, _, s in scored]
    return {"basis": basis, "headline_case": name, "inputs": inputs, "assumptions": dict(a), "weights_version": w.get("version"),
            "quantum": _r(head["quantum"]), "classical": _r(head["classical"]), "overall": _r(head["overall"]),
            "band": head["band"], "range_overall": [_r(min(overall)), _r(max(overall))], "cases": len(scored),
            "z_scenarios": [{"Z": s["Z"], "overall": _r(s["overall"]), "band": s["band"]} for s in z],
            "factors": {k: _r(v) for k, v in head["factors"].items()}}


def estimate_for(ident: dict) -> dict | None:
<<<<<<< HEAD
    """The project's labelled estimate (stego_analyzer/estimate.py) for RSA. With the public key (or the private key you gave)
    the modulus is exact - a toy modulus then gets no estimate at all, since the Shor stage attacks it directly (state
    "toy_use_shor_stage"). Without a key the headline is the largest candidate size."""
=======
    """The project's labelled estimate (stego_analyzer/estimate.py) for RSA. With the public key the modulus is exact (a toy
    modulus gets no estimate: the Shor stage attacks it); without it the headline is the largest candidate size."""
>>>>>>> eb3180ef6dd7c75f51a7d249361440f754e408c9
    if ident["kind"] != "rsa_blocks":
        return None
    e = est.estimate_for_modulus(ident["modulus"]) if ident.get("modulus") else est.estimate_shor(max(ident["modulus_bits_candidates"]))
    if e.get("state") == "vulnerable_estimate":
        e = dict(e, logical_qubits=e["logical_qubits_beauregard"])          # alias for the simpler callers (the page, the CSV)
    return e


def extracted_for(detection: dict, ident: dict | None) -> dict:
    """The hidden data exactly as found: text, a preview, and (for RSA) the first few ciphertext blocks.

    For plain text this "text" IS the hidden message (nothing is encrypted); for RSA or a hybrid blob it is the
    ciphertext, never the decrypted message."""
    text = detection["payload"].decode("ascii", errors="replace")
    text_truncated = len(text) > MAX_TEXT_CHARS
    if text_truncated:
        text = text[:MAX_TEXT_CHARS]
    blocks_preview = None
    if ident and ident.get("kind") == "rsa_blocks" and ident.get("block_hex_width"):
        width = ident["block_hex_width"]
        cut = min(len(text), 8 * width)
        blocks_preview = {"hex_width": width, "count": ident.get("blocks"), "first": [text[i:i + width] for i in range(0, cut, width)]}
    return {"text": text, "preview": text[:PREVIEW_CHARS], "preview_truncated": len(text) > PREVIEW_CHARS,
            "text_truncated": text_truncated, "bytes": detection["length"], "kind": detection["kind"],
            "damaged": detection["damaged"], "blocks_preview": blocks_preview}


def recommendation_for(ident: dict) -> dict | None:
    kind = ident["kind"]
    if kind == "rsa_blocks":
        rec = adv.advise("image", "encryption")
        return {"action": "migrate", "technique": rec["technique"], "parameter_set": rec["parameter_set"],
                "reason": rec["reason"], "source": "src/pqc_advisor.py"}
    if kind == "plaintext":
        rec = adv.advise("image", "encryption")
        return {"action": "encrypt first", "technique": rec["technique"], "parameter_set": rec["parameter_set"],
                "reason": "The message is not encrypted at all: anyone who reads the image reads the message. Encrypt it "
                          "before hiding it.", "source": "src/pqc_advisor.py"}
    if kind == "mlkem_hybrid":
        return {"action": "keep", "technique": "ML-KEM-768 + AES-256-GCM (already in use)", "parameter_set": "ML-KEM-768",
                "reason": "The encryption is post-quantum. What remains: the embedding has no key, so anyone can extract the "
                          "blob; kyber-py is an educational library, production needs liboqs.", "source": "analyzer"}
    return None


# ----------------------------------------------------------------------------------------------- report
def build_report(file_info: dict, detection: dict | None, ident: dict | None, quantum: dict, error: dict | None = None,
                 assumptions: dict | None = None, keyless: dict | None = None, owner: dict | None = None,
                 classical: dict | None = None) -> dict:
    """Assemble the report. `error` ({"reason", "message"}) when the input could not be read at all."""
    report = {"schema_version": SCHEMA_VERSION, "generated": datetime.date.today().isoformat(), "input": file_info,
              "limits": LIMITS}
    if error:
        report.update(status="unrecognised", headline=f"Not analysed: {error['message']}", method=None, cipher=None, extracted=None,
                      quantum={"status": "not_applicable", "label": "no payload"}, estimate=None, risk=None,
                      recommendation=None, error=error)
        return report
    method = {"name": detection["method"], "kind": detection["kind"], "damaged": detection["damaged"],
              "hidden_bytes": detection["length"], "tried": detection["tried"], "stats": detection["stats"]}
    report["method"] = method
    if detection["method"] == "none":
        report.update(status="unrecognised", headline="No hidden data recognised (this does not prove the image is clean)",
                      cipher=None, extracted=None, quantum={"status": "not_applicable", "label": "no payload"}, estimate=None,
                      risk=None, recommendation=None)
    elif detection["method"] == "ambiguous":
        report.update(status="unrecognised", headline="Both mechanisms fit; the image is ambiguous", cipher=None, extracted=None,
                      quantum={"status": "not_applicable", "label": "no payload"}, estimate=None, risk=None, recommendation=None)
    else:
        report["cipher"] = ident
        report["extracted"] = extracted_for(detection, ident)
        report["quantum"] = quantum
        report["keyless"] = keyless
        report["owner"] = owner
        report["classical"] = classical
        report["estimate"] = estimate_for(ident)
        report["risk"] = risk_for(ident, assumptions)
        report["recommendation"] = recommendation_for(ident)
        recognised = ident["kind"] in ("rsa_blocks", "mlkem_hybrid", "plaintext")
        report["status"] = "recognised" if recognised else "unrecognised"
        report["headline"] = f"{detection['method'].upper()} embedding; payload: {ident['label']}"
    return report


def summary_rows(report: dict) -> list:
    """Flat (field, value) rows for the CSV and the dashboard."""
    rows = [("status", report["status"]), ("headline", report["headline"]),
            ("file", report["input"].get("name")), ("format", report["input"].get("format")),
            ("size", f"{report['input'].get('width')} x {report['input'].get('height')}" if report["input"].get("width") else None)]
    if report.get("method"):
        m = report["method"]
        rows += [("method", m["name"]), ("hidden bytes", m["hidden_bytes"]), ("payload damaged", m["damaged"])]
    if report.get("extracted"):
        x = report["extracted"]
        rows.append(("hidden data (as found)", x["preview"] + (" ..." if x["preview_truncated"] else "")))
    if report.get("cipher"):
        c = report["cipher"]
        rows += [("cipher", c["label"]), ("confidence", c.get("confidence")), ("modulus bits", c["modulus_bits"] if c["modulus_bits"] else
                                         (", ".join(map(str, c["modulus_bits_candidates"][:8])) or None)),
                 ("modulus source", c["modulus_source"]), ("padding", c["padding_hint"])]
    o = report.get("owner")
    if o:
        rows.append(("message (owner mode)", o["message"]) if o["status"] == "decrypted" else ("owner mode", o["note"]))
    k = report.get("classical")
    c = report.get("cipher") or {}
    if (k and k["status"] == "not_requested" and c.get("kind") == "rsa_blocks" and c.get("modulus") and c.get("key_matches")
            and 35 < c["modulus"] and c["modulus_bits"] <= 64):
        rows.append(("classical attack", f"not requested: this modulus is only {c['modulus_bits']} bits and an ordinary computer can factor it "
                                         f"(use --classical, or the classical box on the page, to recover the message)"))
    if k and k["status"] not in ("not_requested", "not_applicable"):
        rows.append(("classical attack", f"{k['status']}: {k['label']}"))
        if k["factors"]:
            rows.append(("classical factors", f"{k['factors'][0]} x {k['factors'][1]} (found in {k['seconds']} s)"))
        if k["message"] is not None:
            rows.append(("message (classical attack)", k["message"]))
        elif k["note"]:
            rows.append(("classical note", k["note"]))
    q = report.get("quantum")
    if q:
        rows += [("quantum stage", q["status"]), ("quantum label", q.get("label"))]
        if q.get("factors"):
            rows.append(("factors found", f"{q['factors'][0]} x {q['factors'][1]}"))
        if q.get("message") is not None:
            rows.append(("message recovered", q["message"]))
    kl = report.get("keyless")
    if kl:
        rows += [("key-free search", f"{kl['status']} ({kl['label']})")]
        if kl.get("message") is not None:
            rows.append(("message read without the key" if kl["status"] == "recovered" else "best guess without the key", kl["message"]))
        if kl.get("candidates"):
            top = kl["candidates"][0]
            rows.append(("key found by the search", f"n = {top['n']} = {top['p']} x {top['q']}, " + (f"e = {top['e']}" if top["e_known"]
                                                                                                  else f"equivalent e = {top['e']}")))
            rows.append(("other readable texts", "; ".join(repr(c["message"]) for c in kl["candidates"][1:4]) or None))
        qc = kl.get("quantum_confirmation")
        if qc:
            rows.append(("Shor confirmation", ("confirmed" if qc["confirmed"] else f"not confirmed ({qc['state']})") +
                         (f", factors {qc['factors'][0]} x {qc['factors'][1]}, {qc.get('label')}" if qc.get("factors") else "")))
    if report.get("estimate"):
        e = report["estimate"]
        if e.get("state") == "toy_use_shor_stage":
            rows.append(("estimate", e["label"]))
        else:
            rows += [("estimate", f"{e['logical_qubits_beauregard']} logical qubits (2n + 3) for a {e['modulus_bits']}-bit modulus; "
                                  f"{e['logical_qubits_gidney_ekera']} by the Gidney-Ekera formula"),
                     ("estimate label", e["label"])]
    if report.get("risk"):
        r = report["risk"]
        rows += [("risk quantum %", r["quantum"]), ("risk classical %", r["classical"]), ("risk overall %", r["overall"]),
                 ("risk band", r["band"]), ("risk range overall %", f"{r['range_overall'][0]} to {r['range_overall'][1]}"),
                 ("risk basis", r["basis"]), ("weights version", r["weights_version"])]
        rows += [(f"risk overall % at Z={s['Z']}", s["overall"]) for s in r["z_scenarios"]]
    if report.get("recommendation"):
        rec = report["recommendation"]
        rows += [("recommendation", f"{rec['action']}: {rec['technique']}"), ("recommendation reason", rec["reason"])]
    return rows


# ----------------------------------------------------------------------------------------------- export
def csv_safe(value):
    if value is None:
        return ""
    if isinstance(value, (bool, int, float)):
        return str(value)
    text = str(value)
    if text.lstrip()[:1] in ("=", "+", "-", "@", "\t", "\r") and not _NUMBER.match(text.strip()):
        return "'" + text
    return text


def to_csv_bytes(report: dict) -> bytes:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(["field", "value"])
    for field, value in summary_rows(report):
        writer.writerow([csv_safe(field), csv_safe(value)])
    return ("\ufeff" + out.getvalue()).encode("utf-8")


def _pdf_text(value) -> str:
    text = "" if value is None else str(value)
    text = "".join(ch if ch in "\n\t" or ord(ch) >= 32 else " " for ch in text)
    return text.encode("cp1252", "replace").decode("cp1252")


def to_pdf_bytes(report: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    base = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=base["BodyText"], fontName="Helvetica", fontSize=9.5, leading=13)
    cell = ParagraphStyle("cell", parent=body, fontSize=8.5, leading=11)
    h1 = ParagraphStyle("h1", parent=base["Title"], fontName="Helvetica-Bold", fontSize=17, leading=21, alignment=0)
    h2 = ParagraphStyle("h2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=11, leading=14, spaceBefore=8)

    def P(text, style=body):
        return Paragraph(escape(_pdf_text(text)), style)

    story = [P("Stego analyzer report", h1), P(f"PQC Migration Advisor, Phase 2  |  generated {report['generated']}"), Spacer(1, 6),
             P(report["headline"], h2)]
    table = Table([[P(f, cell), P(v, cell)] for f, v in summary_rows(report)], colWidths=[5.2 * cm, 11.8 * cm])
    table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story += [table, P("Limits", h2)] + [P("- " + t) for t in report["limits"]]
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.8 * cm, rightMargin=1.8 * cm, topMargin=1.6 * cm, bottomMargin=1.6 * cm,
                      title="Stego analyzer report", author="PQC Migration Advisor").build(story)
    return buf.getvalue()
