"""
analysis.py - everything the website computes from a scan (no Streamlit here).

    analyse(findings)  ->  {"findings", "mapped", "cbom", "unmapped"}
    phase_of(mapped)   ->  (phase number, reason)       rule-based migration phase
    recommend(mapped)  ->  purpose-aware PQC recommendation (text)

The phases are a simple rule-based roadmap. The composite 0-100 risk score
(Week 3) will refine the order inside each phase; it does not replace them.
"""
import quantum_mapper as qm
import cbom as cbom_mod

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
    """Purpose-aware PQC recommendation. A signature never gets ML-KEM."""
    canon = m.get("canonical_primitive")
    flags = set(m.get("flags") or [])
    purpose = m.get("usage_purpose")
    size = m.get("size_used_bits") or m.get("key_size")
    if m.get("primitive") == "RNG":
        return "Use a CSPRNG (SecureRandom, crypto.randomBytes, secrets)"
    if canon in PUBLIC_KEY:
        if purpose in SIGNATURE:
            return "ML-DSA-65 (FIPS 204); SLH-DSA for long-lived or firmware signatures"
        if purpose in CONFIDENTIALITY or canon == "DH":
            return "ML-KEM-768 (FIPS 203) + AES-256-GCM"
        return "ML-KEM-768 for encryption / key exchange, ML-DSA-65 for signatures (depends on purpose)"
    if canon == "AES":
        return "AES-256-GCM" if (size or 0) < 256 or "ECB" in flags else "Keep AES-256 (use GCM, not ECB)"
    if canon == "SHA" or m.get("primitive") == "SHA":
        return "SHA-256 or SHA3-256 (SHA-384+ for long-term)" if "WEAK_HASH" in flags else "Keep: SHA-256 or larger"
    return "Manual review"


def analyse(findings):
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
        m["recommendation"] = recommend(m)
        mapped.append(m)
    try:
        cbom = cbom_mod.build_cbom(mapped, None)
    except Exception as exc:
        cbom = {"entries": [], "entry_count": 0, "finding_count": len(mapped),
                "unmapped": [], "notes": ["CBOM could not be built: %s" % exc]}
    return {"findings": findings, "mapped": mapped, "cbom": cbom, "unmapped": unmapped}


def phase_counts(mapped):
    counts = {p: 0 for p in PHASES}
    for m in mapped:
        counts[m["phase"]] += 1
    return counts
