"""
exports.py - the files the website offers for download (Solo plan, Day 26). No Streamlit here.

    findings_csv(mapped)            ranked findings, one row per finding
    rows_csv(rows, columns)         any table (for example the filtered view on the Findings page)
    cbom_csv(cbom)                  the CBOM, one row per entry
    cbom_json(cbom)                 the project's CBOM JSON (schemas/cbom.schema.json)
    cyclonedx(analysis, ...)        CycloneDX 1.6 BOM with one cryptographic-asset per CBOM entry
    report_pdf(analysis, ...)       the manager report: summary, top 10 risks, phased roadmap, limitations
    as_download(text)               CSV text -> bytes Excel opens correctly (UTF-8 with BOM)

Everything in a scanned repository is untrusted text (file names, snippets). Three rules follow from that:
  * CSV: a cell that starts with = + - @ (or a tab / CR) is prefixed with ' so a spreadsheet does not run it
    as a formula.
  * PDF: every piece of text is XML-escaped before it goes into a reportlab Paragraph, because Paragraph
    understands <img src=...> and would read a local file named in a repository path.
  * CycloneDX: values are only put into JSON, never interpreted.
"""
import csv
import datetime
import hashlib
import io
import json
import re
import uuid
from xml.sax.saxutils import escape

import risk as risk_mod
from pqcweb import analysis as A

TOOL_NAME, TOOL_VERSION = "PQC Migration Advisor", "1.0.0"
CYCLONEDX_SPEC = "1.6"


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------
_NUMBER = re.compile(r"[+-]?\d+(?:\.\d+)?$")


def csv_safe(value):
    """A CSV cell that a spreadsheet will show as text, never run as a formula."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if text.lstrip()[:1] in ("=", "+", "-", "@", "\t", "\r") and not _NUMBER.match(text.strip()):
        return "'" + text
    return text


def rows_csv(rows, columns):
    """CSV text for `rows` (dicts) with the given columns. Lines end in CRLF."""
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\r\n")
    w.writerow(columns)
    for row in rows:
        w.writerow([csv_safe(row.get(c)) for c in columns])
    return out.getvalue()


def as_download(text):
    """UTF-8 with a byte order mark: Excel then reads non-ASCII file names and code correctly."""
    return ("\ufeff" + text).encode("utf-8")


FINDING_COLUMNS = ("rank", "risk_score", "risk_band", "project", "file", "line", "language", "primitive", "key_size",
                   "key_size_source", "key_size_assumed", "usage_purpose", "flags", "quantum_algorithm", "impact",
                   "phase", "recommendation", "confidence", "wrapper", "caller_files")


def ranked(mapped):
    """Findings highest risk first; ties by file and line (the order of every page and of the PDF)."""
    return sorted(mapped, key=lambda m: (-m["risk_score"], m["file"], m["line"]))


def findings_csv(mapped):
    rows = []
    for rank, m in enumerate(ranked(mapped), 1):
        rows.append({
            "rank": rank, "risk_score": m["risk_score"], "risk_band": m["risk_band"], "project": m.get("project"),
            "file": m["file"], "line": m["line"], "language": m.get("language"), "primitive": m["primitive"],
            "key_size": m.get("key_size"), "key_size_source": m.get("key_size_source"),
            "key_size_assumed": "yes" if m.get("risk_assumed_size") else "no",
            "usage_purpose": m.get("usage_purpose"), "flags": ";".join(m.get("flags") or []),
            "quantum_algorithm": m.get("quantum_algorithm"), "impact": m.get("impact"),
            "phase": A.PHASES[m["phase"]][0], "recommendation": m["recommendation"],
            "confidence": m.get("confidence"), "wrapper": m.get("wrapper"), "caller_files": m.get("caller_count", 0)})
    return rows_csv(rows, FINDING_COLUMNS)


CBOM_COLUMNS = ("id", "project", "primitive", "key_size_bits", "size_status", "locations", "location_count",
                "quantum_algorithm", "quantum_impact", "logical_qubits", "classical_status", "padding_status",
                "risk_score", "risk_band", "risk_rank", "recommended_pqc", "standard", "action")


def cbom_csv(cbom):
    rows = []
    for e in cbom.get("entries", []):
        risk = e.get("risk") or {}
        rows.append({
            "id": e["id"], "project": e["project"], "primitive": e["primitive"], "key_size_bits": e["key_size_bits"],
            "size_status": e["size_status"], "locations": "; ".join(e["files"]), "location_count": len(e["files"]),
            "quantum_algorithm": e["quantum_risk"]["algorithm"], "quantum_impact": e["quantum_risk"]["impact"],
            "logical_qubits": e["quantum_risk"].get("logical_qubits_estimate"),
            "classical_status": e["classical_risk"]["status"], "padding_status": e["padding_risk"]["status"],
            "risk_score": risk.get("score"), "risk_band": risk.get("band"), "risk_rank": risk.get("rank"),
            "recommended_pqc": e["recommended_pqc"]["algorithm"], "standard": e["recommended_pqc"]["standard"],
            "action": e["recommended_pqc"]["action"]})
    return rows_csv(rows, CBOM_COLUMNS)


def cbom_json(cbom):
    """The CBOM in the project's own JSON format."""
    return json.dumps(cbom, indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# CycloneDX 1.6
# ---------------------------------------------------------------------------
_OIDS = {"RSA": "1.2.840.113549.1.1.1", "ECC": "1.2.840.10045.2.1", "DH": "1.2.840.113549.1.3.1",
         "DSA": "1.2.840.10040.4.1"}
_HASH_OIDS = {"MD5": "1.2.840.113549.2.5", "SHA-1": "1.3.14.3.2.26", "SHA-224": "2.16.840.1.101.3.4.2.4",
              "SHA-256": "2.16.840.1.101.3.4.2.1", "SHA-384": "2.16.840.1.101.3.4.2.2",
              "SHA-512": "2.16.840.1.101.3.4.2.3"}
_FUNCTIONS = {"encrypt": ["encrypt"], "decrypt": ["decrypt"], "sign": ["sign"], "verify": ["verify"],
              "keygen": ["keygen"], "key-agreement": ["keygen", "keyderive"], "hash": ["digest"],
              "random": ["generate"], "key-material": ["other"], "unknown": ["unknown"]}
_CURVES = (("secp256k1", "secp256k1"), ("secp256r1", "P-256"), ("prime256v1", "P-256"), ("p-256", "P-256"),
           ("secp384r1", "P-384"), ("p-384", "P-384"), ("secp521r1", "P-521"), ("p-521", "P-521"),
           ("ed25519", "Ed25519"), ("x25519", "X25519"), ("ed448", "Ed448"), ("x448", "X448"))


def _evidence_text(findings):
    return " ".join("%s %s" % (m.get("pattern_id") or "", m.get("snippet") or "") for m in findings)


def _hash_name(findings):
    text = _evidence_text(findings).upper().replace("_", "").replace("-", "")
    for key, name in (("MD5", "MD5"), ("MD4", "MD4"), ("SHA1", "SHA-1"), ("SHA224", "SHA-224"), ("SHA256", "SHA-256"),
                      ("SHA384", "SHA-384"), ("SHA512", "SHA-512"), ("SHA3", "SHA-3")):
        if key in text:
            return name
    return None


def _curve(findings):
    text = _evidence_text(findings).lower()
    for needle, name in _CURVES:
        if needle in text:
            return name
    return None


def _mode(findings):
    flags = {f for m in findings for f in (m.get("flags") or [])}
    if "ECB" in flags:
        return "ecb"
    found = re.search(r"\b(cbc|ecb|ctr|gcm|cfb|ofb|ccm)\b", _evidence_text(findings).lower())
    return found.group(1) if found else "unknown"


def _padding(findings):
    flags = {f for m in findings for f in (m.get("flags") or [])}
    if "NO_PADDING" in flags:
        return "raw"
    if "PKCS1_V15" in flags:
        return "pkcs1v15"
    if "OAEP" in _evidence_text(findings).upper():
        return "oaep"
    return None


def _classical_level(canonical, bits):
    """Comparable classical strength in bits (NIST SP 800-57 Part 1 Rev. 5, Table 2); None when not applicable."""
    if not bits:
        return None
    if canonical in ("RSA", "DH", "DSA"):
        for floor, level in ((15360, 256), (7680, 192), (3072, 128), (2048, 112), (1024, 80)):
            if bits >= floor:
                return level
        return None
    if canonical == "ECC":
        return bits // 2 if bits >= 160 else None
    if canonical == "AES":
        return bits
    return None


def _quantum_level(canonical, bits, hash_name):
    """NIST post-quantum security category (0 = no protection against a quantum computer)."""
    if canonical in ("RSA", "ECC", "DH", "DSA"):
        return 0
    if canonical == "AES":
        return {128: 1, 192: 3, 256: 5}.get(bits)
    if canonical == "SHA":
        return {"MD5": 0, "SHA-1": 0, "SHA-256": 2, "SHA-384": 4}.get(hash_name)
    return None


def _primitive_kind(canonical, purposes):
    if canonical == "RSA":
        # RSA is a public-key encryption primitive; it is called a signature primitive only when the code
        # shows signing or verifying and no encryption
        if purposes & {"sign", "verify"} and not purposes & {"encrypt", "decrypt"}:
            return "signature"
        return "pke"
    if canonical == "ECC":
        if "key-agreement" in purposes:
            return "key-agree"
        return "signature" if purposes & {"sign", "verify"} else "unknown"
    return {"DH": "key-agree", "DSA": "signature", "AES": "block-cipher", "SHA": "hash",
            "RNG": "drbg"}.get(canonical, "other")


def _split_ref(text):
    file, _, line = str(text).rpartition(":")
    return (file, int(line)) if file and line.isdigit() else (str(text), None)


def _variant(canonical, group):
    """What tells two uses of the same CBOM entry apart in CycloneDX, where one asset is one algorithm: the hash
    function, the AES mode, the elliptic curve. (RSA padding is a property of how it is used, not another algorithm.)"""
    if canonical == "SHA":
        return _hash_name(group) or ""
    if canonical == "AES":
        mode = _mode(group)
        return "" if mode == "unknown" else mode
    if canonical == "ECC":
        return _curve(group) or ""
    return ""


def _assets(entry, findings):
    """One asset per variant in the entry (usually one). Findings are the mapped findings behind the entry.

    Uses whose variant could not be read join the single known variant; they only stand alone when two or more
    different variants are known, because then they cannot be attributed to either."""
    canonical = (findings[0].get("canonical_primitive") if findings else None) or entry["primitive"]
    groups = {}
    for m in findings:
        groups.setdefault(_variant(canonical, [m]), []).append(m)
    known = [k for k in groups if k]
    if len(known) == 1 and "" in groups:
        groups[known[0]] += groups.pop("")
    if not groups:
        return [_asset(entry, [], None)]
    ordered = sorted(groups.items())
    return [_asset(entry, group, (n if len(ordered) > 1 else None)) for n, (_, group) in enumerate(ordered, 1)]


def _asset(entry, findings, number=None):
    purposes = {m.get("usage_purpose") for m in findings if m.get("usage_purpose")}
    canonical = (findings[0].get("canonical_primitive") if findings else None) or entry["primitive"]
    bits = entry.get("key_size_bits")
    hash_name = _hash_name(findings) if canonical == "SHA" else None
    flags = sorted({f for m in findings for f in (m.get("flags") or [])})
    if canonical == "SHA":
        name = hash_name or "SHA family hash"
    elif canonical == "RNG":
        name = "Random number generator"
    else:
        name = "%s-%s" % (entry["primitive"], bits) if bits else entry["primitive"]
    curve = _curve(findings) if canonical == "ECC" else None
    mode = _mode(findings) if canonical == "AES" else None
    if curve:
        name += " (%s)" % curve
    if mode and mode != "unknown":
        name += "-" + mode.upper()
    algo = {"primitive": _primitive_kind(canonical, purposes)}
    if bits:
        algo["parameterSetIdentifier"] = str(bits)
    if curve:
        algo["curve"] = curve
    if mode:
        algo["mode"] = mode
    padding = _padding(findings) if canonical == "RSA" else None
    if padding:
        algo["padding"] = padding
    funcs = []
    known = purposes - {"unknown"}                       # "unknown" only when nothing better is known
    for p in sorted(known) or ["unknown"]:
        for f in _FUNCTIONS.get(p, ["other"]):
            if f not in funcs:
                funcs.append(f)
    algo["cryptoFunctions"] = funcs
    classical = _classical_level(canonical, bits)
    if classical is not None:
        algo["classicalSecurityLevel"] = classical
    quantum = _quantum_level(canonical, bits, hash_name)
    if quantum is not None:
        algo["nistQuantumSecurityLevel"] = quantum
    crypto = {"assetType": "algorithm", "algorithmProperties": algo}
    oid = _HASH_OIDS.get(hash_name) if canonical == "SHA" else _OIDS.get(canonical)
    if oid:
        crypto["oid"] = oid
    risk = entry.get("risk") or {}
    rec = entry["recommended_pqc"]
    props = [("cbom-id", entry["id"]), ("risk-score", risk.get("score")), ("risk-band", risk.get("band")),
             ("risk-rank", risk.get("rank")), ("quantum-algorithm", entry["quantum_risk"]["algorithm"]),
             ("quantum-impact", entry["quantum_risk"]["impact"]), ("key-size-status", entry["size_status"]),
             ("uses", ",".join(sorted(known))), ("flags", ",".join(flags)), ("recommended-pqc", rec["algorithm"]),
             ("recommended-standard", rec["standard"]), ("recommended-action", rec["action"]),
             ("findings", len(findings) or len(entry["files"]))]
    occurrences = []
    refs = sorted({"%s:%s" % (m["file"], m["line"]) for m in findings}) or entry["files"]
    for ref in refs:
        file, line = _split_ref(ref)
        occ = {"location": file}
        if line is not None:
            occ["line"] = line
        occurrences.append(occ)
    ref = "crypto-asset/" + entry["id"] + ("/%d" % number if number else "")
    return {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "description": "%s in %d place(s). Quantum impact: %s." % (name, len(occurrences),
                                                                       entry["quantum_risk"]["impact"]),
            "cryptoProperties": crypto, "evidence": {"occurrences": occurrences},
            "properties": [{"name": "pqc-advisor:" + k, "value": str(v)} for k, v in props if v not in (None, "")]}


def cyclonedx(analysis, label=None, params=None, timestamp=None):
    """A CycloneDX 1.6 BOM (as a dict) with one cryptographic-asset component per algorithm in the CBOM.

    A CBOM entry groups uses of one primitive and key size; when they differ in hash function, AES mode or curve
    they become separate assets (bom-ref CBOM-006/1, CBOM-006/2), because one asset is one algorithm.

    The serial number is a UUID derived from the content, so the same scan gives the same file; the metadata
    timestamp is only written when `timestamp` is given.
    """
    cbom = analysis["cbom"]
    entries = cbom.get("entries", [])
    by_ref = {}
    for m in analysis["mapped"]:
        by_ref.setdefault((m.get("project"), "%s:%s" % (m["file"], m["line"])), []).append(m)
    components = []
    for e in entries:
        found = [m for ref in e["files"] for m in by_ref.get((e["project"], ref), [])]
        components += _assets(e, found)
    projects = sorted({e["project"] for e in entries})
    app_name = label or (projects[0] if len(projects) == 1 else "scanned code")
    params = params or risk_mod.RiskParams()
    meta = {"tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": TOOL_VERSION}]},
            "component": {"type": "application", "bom-ref": "application", "name": str(app_name)},
            "properties": [{"name": "pqc-advisor:" + k, "value": str(v)} for k, v in (
                ("sensitivity", params.sensitivity), ("shelf-life-years", params.shelf_life_years),
                ("migration-years", params.migration_years), ("years-to-crqc", params.years_to_crqc),
                ("exposure", "auto" if params.exposure is None else params.exposure),
                ("cbom-version", cbom.get("cbom_version")))]}
    if timestamp:
        meta["timestamp"] = timestamp
    bom = {"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX",
           "specVersion": CYCLONEDX_SPEC, "version": 1, "metadata": meta, "components": components,
           "dependencies": [{"ref": "application", "dependsOn": [c["bom-ref"] for c in components]}]}
    digest = hashlib.sha256(json.dumps(bom, sort_keys=True).encode("utf-8")).hexdigest()
    bom["serialNumber"] = "urn:uuid:" + str(uuid.UUID(digest[:32]))
    return bom


def cyclonedx_json(analysis, label=None, params=None, timestamp=None):
    return json.dumps(cyclonedx(analysis, label, params, timestamp), indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# PDF manager report
# ---------------------------------------------------------------------------
_PDF_MAP = {"\u2265": ">=", "\u2264": "<=", "\u2192": "->", "\u2190": "<-", "\u2308": "", "\u2309": "", "\u2082": "2",
            "\u00b2": "2", "\u2212": "-", "\u2248": "~", "\u2260": "!=", "\u00a0": " ", "\u200b": ""}


def _pdf_text(value, limit=None):
    """Text that Helvetica (Windows-1252) can show: unknown characters become '?', control characters go."""
    text = "" if value is None else str(value)
    for old, new in _PDF_MAP.items():
        text = text.replace(old, new)
    text = "".join(ch if ch in "\n\t" or ord(ch) >= 32 else " " for ch in text)
    text = text.encode("cp1252", "replace").decode("cp1252")
    if limit and len(text) > limit:
        text = text[:limit - 3].rstrip() + "..."
    return text


def _clip_left(text, limit):
    text = _pdf_text(text)
    return text if len(text) <= limit else "..." + text[-(limit - 3):]


LIMITATIONS = (
    "Detection is pattern- and syntax-based. Cryptography that is obfuscated, loaded dynamically, generated or "
    "hidden behind a wrapper the tool cannot follow can be missed: this report shows what was found, not proof that "
    "nothing else exists.",
    "A key size is only known where the code states it (a literal, a constant it can follow, a named curve). Where it "
    "is unknown, a typical size is assumed and the finding is marked as assumed.",
    "The risk score is a ranking aid built on stated assumptions (data sensitivity, data shelf life, exposure, years "
    "to migrate, years until a quantum computer). The last one is an assumption, not a forecast; change them and the "
    "ranking changes.",
    "Qubit figures are logical qubits for the textbook circuits; the physical qubits needed after error correction "
    "are far more. The Shor's demonstration in the tool runs on toy sizes in a simulator.",
    "Suggested code changes are templates for the common shapes of each primitive. Python patches are checked by "
    "running a round-trip test; Java and JavaScript patches are syntax-checked, and executed only where the tools are "
    "installed. No patch is applied automatically, and none proves that the whole application still works: review and "
    "run your own tests.",
    "The post-quantum libraries used in generated helpers are educational or not FIPS-validated. For production use a "
    "validated provider (for example liboqs, OpenSSL 3.5+ or BouncyCastle).",
)


def report_pdf(analysis, label=None, params=None, generated=None):
    """The manager report as PDF bytes: summary, top 10 risks, phased roadmap, assumptions and limitations."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    params = params or risk_mod.RiskParams()
    mapped = ranked(analysis["mapped"])
    generated = generated or datetime.date.today().isoformat()
    label = _pdf_text(label or "scanned code", 80)
    base = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=base["BodyText"], fontName="Helvetica", fontSize=9.5, leading=13)
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10)
    cell = ParagraphStyle("cell", parent=body, fontSize=7.5, leading=9)
    head = ParagraphStyle("head", parent=cell, fontName="Helvetica-Bold", textColor=colors.white)
    h1 = ParagraphStyle("h1", parent=base["Title"], fontName="Helvetica-Bold", fontSize=20, leading=24, alignment=0)
    h2 = ParagraphStyle("h2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=13, leading=16,
                        spaceBefore=12, spaceAfter=5)
    h3 = ParagraphStyle("h3", parent=base["Heading3"], fontName="Helvetica-Bold", fontSize=10.5, leading=13,
                        spaceBefore=7, spaceAfter=2)

    def P(text, style=body):
        return Paragraph(escape(_pdf_text(text)), style)

    band_colors = {"Critical": colors.HexColor("#b71c1c"), "High": colors.HexColor("#e65100"),
                   "Medium": colors.HexColor("#f9a825"), "Low": colors.HexColor("#2e7d32")}
    counts = A.band_counts(mapped)
    phases = A.phase_counts(mapped)
    files = {m["file"] for m in mapped}
    assumed = sum(1 for m in mapped if m.get("risk_assumed_size"))
    mosca = A.mosca(params)

    story = [P("Post-quantum migration report", h1),
             P("%s  |  generated %s  |  %s" % (label, _pdf_text(generated), TOOL_NAME), small), Spacer(1, 6)]

    story.append(P("1. Summary", h2))
    if not mapped:
        story.append(P("No cryptography was found in the scanned code. See the limitations at the end of this report: "
                       "that is not proof that none exists."))
    else:
        story.append(P("The scan found %d uses of cryptography in %d file(s). %d of them are rated Critical or High. "
                       "%d are classically weak or insecure today and should be fixed first, whatever happens with "
                       "quantum computers." % (len(mapped), len(files), counts["Critical"] + counts["High"], phases.get(0, 0))))
        story.append(Spacer(1, 4))
        band_rows = [[P(b, head) for b in A.BAND_ORDER], [P(str(counts[b]), body) for b in A.BAND_ORDER]]
        t = Table(band_rows, colWidths=[4.2 * cm] * 4)
        style = [("BACKGROUND", (i, 0), (i, 0), band_colors[b]) for i, b in enumerate(A.BAND_ORDER)]
        t.setStyle(TableStyle(style + [("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("ALIGN", (0, 0), (-1, -1), "CENTER")]))
        story += [t, Spacer(1, 6),
                  P("Harvest now, decrypt later: " + mosca["text"]),
                  Spacer(1, 3),
                  P("Public-key encryption and key exchange carry this risk; signatures do not, because an old "
                    "signature cannot be recorded and forged later.", small)]
        if assumed:
            story.append(P("%d finding(s) have a key size that could not be read from the code; a typical size was "
                           "assumed for their score." % assumed, small))

    story.append(P("2. The 10 highest risks", h2))
    if mapped:
        rows = [[P(h, head) for h in ("#", "Risk", "Band", "Where", "What", "Recommended change")]]
        styles = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263238")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                  ("GRID", (0, 0), (-1, -1), 0.3, colors.lightgrey), ("TOPPADDING", (0, 0), (-1, -1), 2),
                  ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]
        for i, m in enumerate(mapped[:10], 1):
            what = "%s %s" % (m["primitive"], m.get("usage_purpose") or "")
            if m.get("key_size"):
                what += " (%s bit%s)" % (m["key_size"], "" if m.get("key_size_source") != "unknown" else ", assumed")
            rows.append([P(i, cell), P(m["risk_score"], cell), P(m["risk_band"], cell),
                         P("%s:%s" % (_clip_left(m["file"], 46), m["line"]), cell), P(what.strip(), cell),
                         P(_pdf_text(m["recommendation"], 150), cell)])
            styles.append(("BACKGROUND", (2, i), (2, i), colors.HexColor({"Critical": "#ffcdd2", "High": "#ffe0b2",
                                                                          "Medium": "#fff9c4", "Low": "#c8e6c9"}[m["risk_band"]])))
        t = Table(rows, colWidths=[0.95 * cm, 1.1 * cm, 1.5 * cm, 4.6 * cm, 3.4 * cm, 5.85 * cm], repeatRows=1)
        t.setStyle(TableStyle(styles))
        story.append(t)
    else:
        story.append(P("Nothing to rank."))

    story.append(P("3. Roadmap by phase", h2))
    story.append(P("Findings are placed in a phase by rule, and ranked by risk score inside it."))
    for n, (name, why) in A.PHASES.items():
        group = [m for m in mapped if m["phase"] == n]
        story.append(P("Phase %d: %s (%d finding%s)" % (n, name, len(group), "" if len(group) == 1 else "s"), h3))
        story.append(P(why, small))
        for m in group[:5]:
            story.append(P("- %s %s  %s:%s  %s %s  ->  %s" % (m["risk_score"], m["risk_band"], _clip_left(m["file"], 60),
                                                              m["line"], m["primitive"], m.get("usage_purpose") or "",
                                                              _pdf_text(m["recommendation"], 110)), cell))
        if len(group) > 5:
            story.append(P("... and %d more in this phase (see the CSV export)." % (len(group) - 5), cell))
        if not group:
            story.append(P("Nothing in this phase.", cell))

    story.append(P("4. Assumptions behind the scores", h2))
    story.append(P("Data sensitivity %g (0 public, 1 secret). Data shelf life %g years. Migration time %g years. "
                   "Years until a quantum computer breaks RSA and elliptic curves: %g (an assumption). System "
                   "exposure: %s." % (params.sensitivity, params.shelf_life_years, params.migration_years,
                                      params.years_to_crqc, "judged from file paths and callers" if params.exposure is None
                                      else "%g (stated)" % params.exposure)))

    story.append(P("5. Limitations", h2))
    for text in LIMITATIONS:
        story.append(P("- " + text, body))
        story.append(Spacer(1, 2))
    unmapped = len(analysis.get("unmapped") or [])
    if unmapped:
        story.append(P("- %d finding(s) could not be mapped to a known primitive and are not in this report." % unmapped, body))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.grey)
        canvas.drawString(1.8 * cm, 1.1 * cm, "%s  |  %s" % (TOOL_NAME, label))
        canvas.drawRightString(A4[0] - 1.8 * cm, 1.1 * cm, "Page %d" % doc.page)
        canvas.restoreState()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.8 * cm, rightMargin=1.8 * cm, topMargin=1.6 * cm,
                            bottomMargin=1.8 * cm, title="Post-quantum migration report: " + label, author=TOOL_NAME,
                            subject="Cryptographic inventory and migration roadmap", invariant=1)
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
