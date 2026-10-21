"""
analysis.py - everything the website computes from a scan (no Streamlit here).

    analyse(findings)  ->  {"findings", "mapped", "cbom", "unmapped"}
    phase_of(mapped)   ->  (phase number, reason)       rule-based migration phase
    recommend(mapped)  ->  purpose-aware PQC recommendation (text)
    rescore(analysis, params) -> the same analysis scored with other risk assumptions (sliders, Day 24)
    mosca(params)      ->  the shelf-life + migration-time vs years-to-quantum-computer comparison
    score_breakdown(m) ->  rows that add up to one finding's risk score
    format_context(m)  ->  the +-5 lines around a finding, the flagged line marked

The phases are a simple rule-based roadmap. The composite 0-100 risk score
(risk.py) ranks findings inside each phase; it does not replace the phases.
"""
import quantum_mapper as qm
import cbom as cbom_mod
import recommend as rec_engine
import risk as risk_mod

PHASES = {
    0: ("Fix now", "Classically weak or insecure: broken without any quantum computer"),
    1: ("0-6 months", "Public-key confidentiality (encryption, key exchange): exposed to harvest-now-decrypt-later"),
    2: ("6-12 months", "Signatures and authentication: forgeable once a quantum computer exists"),
    3: ("Later", "Symmetric ciphers and hashes: only weakened by Grover's algorithm"),
}

WEAK_FLAGS = {
    "NO_PADDING": "textbook RSA without padding",
    "PKCS1_V15": "PKCS#1 v1.5 padding is attackable",
    "ECB": "ECB mode leaks plaintext patterns",
    "WEAK_HASH": "MD5 / SHA-1 are collision-broken",
    "INSECURE_RNG": "not a cryptographically secure random source",
    "HARDCODED_KEY": "key material is hard-coded",
    "HARDCODED_IV": "IV / nonce is hard-coded",
    "SMALL_KEY": "key is too small",
}
FLAG_HELP = dict(WEAK_FLAGS)

PUBLIC_KEY = {"RSA", "ECC", "DH", "DSA"}
CONFIDENTIALITY = {"encrypt", "decrypt", "key-agreement"}
SIGNATURE = {"sign", "verify"}


def phase_of(m):
    """(phase, reason) for one mapped finding."""
    flags = set(m.get("flags") or [])
    canon = m.get("canonical_primitive")
    if m.get("primitive") == "RNG" or "INSECURE_RNG" in flags:
        return 0, WEAK_FLAGS["INSECURE_RNG"]
    hit = sorted(flags & set(WEAK_FLAGS))
    if hit:
        return 0, "; ".join(WEAK_FLAGS[f] for f in hit)
    if m.get("classically_weak"):
        return 0, m.get("size_warning") or "key size is classically weak"
    if canon is None:
        return 3, "unrecognised primitive; manual review needed"
    if canon in PUBLIC_KEY:
        purpose = m.get("usage_purpose")
        if purpose in SIGNATURE:
            return 2, "signature / verification (%s)" % canon
        if purpose in CONFIDENTIALITY or canon == "DH":
            return 1, "%s used for %s" % (canon, purpose if purpose in CONFIDENTIALITY else "key agreement")
        return 1, "%s purpose not determined; treated as confidentiality (harvest-now-decrypt-later)" % canon
    return 3, "%s is weakened, not broken, by Grover's algorithm" % (canon or m.get("primitive"))


def recommend(m):
    """One-line recommendation for the tables. The engine is recommend.py (shared with the CBOM)."""
    return rec_engine.recommend_for(m)["summary"]


def analyse(findings, risk_params=None):
    """Map every finding and build the CBOM. Never raises for bad single findings."""
    mapped, unmapped = [], []
    for f in findings:
        f = dict(f)                                   # never change the caller's data
        for key in ("primitive", "pattern_id", "snippet", "confidence", "description", "language"):
            f.setdefault(key, "")
        f.setdefault("flags", [])
        f.setdefault("usage_purpose", "unknown")
        try:
            m = qm.map_finding(f)
        except Exception as exc:                      # keep the page alive
            unmapped.append({"file": f.get("file"), "line": f.get("line"), "error": str(exc)})
            continue
        m["phase"], m["phase_reason"] = phase_of(m)
        detail = rec_engine.recommend_for(m)
        m["recommendation"] = detail["summary"]
        m["recommendation_detail"] = detail
        r = risk_mod.score_finding(m, risk_params)
        m["risk_score"], m["risk_band"] = r["score"], r["band"]
        m["risk_assumed_size"] = r["assumed_size"]
        m["risk_components"], m["risk_notes"] = r["components"], r["notes"]
        mapped.append(m)
    try:
        cbom = cbom_mod.build_cbom(mapped, None, risk_params)
    except Exception as exc:
        cbom = {"entries": [], "entry_count": 0, "finding_count": len(mapped),
                "unmapped": [], "notes": ["CBOM could not be built: %s" % exc]}
    return {"findings": findings, "mapped": mapped, "cbom": cbom, "unmapped": unmapped}


def phase_counts(mapped):
    counts = {p: 0 for p in PHASES}
    for m in mapped:
        counts[m["phase"]] += 1
    return counts


# ---------------------------------------------------------------------------
# live risk assumptions (Day 24)
# ---------------------------------------------------------------------------
EXPOSURE_CHOICES = {"Auto (from file paths)": None, "Internal only": 0.1, "Partner / VPN": 0.5,
                    "Public internet": 0.95}
BAND_ORDER = ("Critical", "High", "Medium", "Low")


def rescore(a, params):
    """The analysis `a` scored with `params` (risk.RiskParams). Returns a new dict; `a` is not changed.

    Mapping, phases and recommendations do not depend on the assumptions, so only the scores and the CBOM
    entries' risk are recomputed (about 100 ms for 2,000 findings).
    """
    mapped = []
    for m in a["mapped"]:
        m = dict(m)
        r = risk_mod.score_finding(m, params)
        m["risk_score"], m["risk_band"] = r["score"], r["band"]
        m["risk_assumed_size"] = r["assumed_size"]
        m["risk_components"], m["risk_notes"] = r["components"], r["notes"]
        mapped.append(m)
    out = dict(a)
    out["mapped"] = mapped
    try:
        out["cbom"] = cbom_mod.build_cbom(mapped, None, params)
    except Exception as exc:                          # keep the page alive, like analyse()
        out["cbom"] = {"entries": [], "entry_count": 0, "finding_count": len(mapped), "unmapped": [],
                       "notes": ["CBOM could not be built: %s" % exc]}
    return out


def band_counts(mapped):
    counts = {b: 0 for b in BAND_ORDER}
    for m in mapped:
        counts[m["risk_band"]] = counts.get(m["risk_band"], 0) + 1
    return counts


def mosca(params):
    """Mosca's inequality: data that must stay secret for X years, plus Y years to migrate, against the
    Z years until a quantum computer can break the key. X + Y > Z means data recorded today can be read."""
    x, y, z = params.shelf_life_years, params.migration_years, params.years_to_crqc
    margin = x + y - z
    if margin > 0:
        text = ("Data must stay secret %g years and migrating takes %g years: %g years in total, %g more than the "
                "%g years assumed until a quantum computer can break the key. Public-key encryption of this data "
                "is already exposed to harvest-now-decrypt-later: an attacker can record it today and read it later."
                % (x, y, x + y, margin, z))
    else:
        text = ("Data must stay secret %g years and migrating takes %g years: %g years in total, %g less than the "
                "%g years assumed until a quantum computer can break the key. There is time, but only if the "
                "migration starts soon enough to finish before then." % (x, y, x + y, -margin, z))
    return {"shelf_life": x, "migration": y, "crqc": z, "margin": margin, "at_risk": margin > 0, "text": text}


TERMS = (
    ("Q", "Quantum exposure", "algorithm exposure x qubit-cost factor x purpose weight"),
    ("C", "Classical weakness", "flags and small keys: weak without any quantum computer"),
    ("H", "Harvest-now-decrypt-later", "Mosca margin; public-key confidentiality only"),
    ("E", "Exposure", "file path, callers, and the exposure you chose"),
    ("S", "Data sensitivity", "your setting, counted for the larger of Q and C"),
)


def score_breakdown(m):
    """Rows (term, meaning, value 0..1, weight, points) that add up to the finding's risk score.

    The last row, when present, is the floor the formula applies to classically weak or breakable keys."""
    comp = m.get("risk_components") or {}
    if not comp:
        return []
    w = risk_mod.WEIGHTS
    rows = []
    for key, name, meaning in TERMS:
        value = comp.get(key, 0.0)
        eff = value * max(comp.get("Q", 0.0), comp.get("C", 0.0)) if key == "S" else value
        rows.append({"term": "%s  %s" % (key, name), "meaning": meaning, "value": value, "weight": w[key],
                     "points": round(100.0 * w[key] * eff, 1)})
    total = round(sum(r["points"] for r in rows), 1)
    gap = round(m["risk_score"] - total, 1)
    if abs(gap) >= 0.1:
        rows.append({"term": "Floor", "meaning": "classically weak or breakable key: score raised to the floor",
                     "value": None, "weight": None, "points": gap})
    return rows


def format_context(m):
    """The lines around a finding as text with line numbers, `>>` marking the finding's line."""
    ctx = m.get("context")
    if not ctx or not ctx.get("lines"):
        return m.get("snippet") or ""
    width = len(str(ctx["start"] + len(ctx["lines"]) - 1))
    out = []
    for i, text in enumerate(ctx["lines"]):
        n = ctx["start"] + i
        out.append("%s %*d  %s" % (">>" if n == ctx["line"] else "  ", width, n, text))
    return "\n".join(out)
