"""
risk.py - composite 0-100 risk score for one mapped finding (Solo plan, Day 15).

    score_finding(mapped, params)  ->  {"score", "band", "components", "assumed_size", "notes"}
    score_all(mapped, params)      ->  list of mapped findings + risk_* fields, highest first

Formula (every term is 0..1, weights sum to 1):

    raw = 0.40*Q + 0.25*C + 0.15*H + 0.10*E + 0.10*S*max(Q, C)
    score = 100 * raw

    Q  quantum term     algorithm exposure x qubit-cost factor x purpose weight
                        exposure: Shor (RSA/ECC/DH/DSA) = 1.0, Grover: AES-128 ~ 0.4, AES-256 ~ 0.15
                        qubit-cost: log-scaled, 1.0 for a cheap attack (few qubits) down to 0.7
                        purpose weight: signatures 0.85, everything else 1.0
    C  classical weakness   flags (no padding, ECB, small key, weak hash, ...) combined as
                        1 - prod(1 - w); a classically weak finding is also floored at 70, and a key small enough
                        to break today (RSA/DH/DSA < 512 bits, ECC < 160) at 80 = Critical
    H  harvest-now-decrypt-later (Mosca): margin = shelf_life + migration_time - years_to_CRQC,
                        H = clamp(0.5 + margin / 20). Public-key confidentiality only;
                        signatures get H = 0 (an old signature cannot be "harvested" and forged later)
    E  exposure         0.7 * path heuristic + 0.3 * callers (wrappers used by many files); when the user states
                        how exposed the system is (params.exposure 0..1: internal 0.1, partner/VPN 0.5, public
                        internet 0.95) E = 0.5 * that heuristic + 0.5 * the stated exposure
    S  data sensitivity 0..1, chosen by the user (sidebar on the website)

Bands: >= 80 Critical, >= 60 High, >= 35 Medium, else Low.

Assumptions (also shown in the notes of each result):
  * Unknown key size -> a typical size is assumed (RSA/DH/DSA 2048, ECC 256) and flagged.
  * RSA qubits: 2n+3 (project estimate, same as cbom.shor_logical_qubits).
  * ECC qubits: 9n + 2*ceil(log2 n) + 10 (Roetteler et al. 2017; verify before quoting).
  * DH / DSA qubits: the RSA formula on the modulus size (proxy, not a published figure).
  * Logical qubits only, no error-correction overhead.
"""
import math
import os
import sys
from dataclasses import dataclass
from typing import Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

WEIGHTS = {"Q": 0.40, "C": 0.25, "H": 0.15, "E": 0.10, "S": 0.10}
BANDS = ((80, "Critical"), (60, "High"), (35, "Medium"), (0, "Low"))
CLASSICAL_FLOOR = 70.0
BREAKABLE_FLOOR = 80.0          # key small enough to break with ordinary computers today -> Critical
BREAKABLE_BITS = {"RSA": 512, "DH": 512, "DSA": 512, "ECC": 160}   # below this: practically breakable

SHOR_PRIMS = {"RSA", "ECC", "DH", "DSA"}
CONFIDENTIALITY = {"encrypt", "decrypt", "key-agreement"}
SIGNATURE = {"sign", "verify"}
SIGNATURE_WEIGHT = 0.85

DEFAULT_SIZE = {"RSA": 2048, "DH": 2048, "DSA": 2048, "ECC": 256}


def _rsa_qubits(n_bits):
    """2n+3 logical qubits (Beauregard 2003). Same formula as cbom.shor_logical_qubits; kept
    here because cbom imports this module (a test checks both agree)."""
    return 2 * n_bits + 3


QUBIT_LO = _rsa_qubits(512)       # cheapest attack we score  -> factor 1.0
QUBIT_HI = _rsa_qubits(15360)     # most expensive attack     -> factor 0.7
QUBIT_FACTOR_MIN = 0.7

FLAG_WEIGHTS = {
    "NO_PADDING": 0.8, "SMALL_KEY": 0.8, "HARDCODED_KEY": 0.8, "WEAK_HASH": 0.7,
    "ECB": 0.6, "INSECURE_RNG": 0.6, "PKCS1_V15": 0.5, "HARDCODED_IV": 0.4,
}

HIGH_EXPOSURE = ("auth", "login", "api", "web", "server", "service", "gateway", "payment",
                 "tls", "ssl", "net", "session", "token", "crypto")
LOW_EXPOSURE = ("test", "tests", "example", "examples", "demo", "docs", "sample", "fixture",
                "fixtures", "benchmark", "notebook")
CALLERS_CAP = 10


@dataclass(frozen=True)
class RiskParams:
    sensitivity: float = 0.5         # 0..1
    shelf_life_years: float = 10     # how long the data must stay secret
    migration_years: float = 3       # how long migrating this system will take
    years_to_crqc: float = 15        # assumed years until a cryptographically relevant quantum computer
    exposure: Optional[float] = None  # 0..1 how exposed the system is; None = judge by file paths and callers only


def _clamp(x, lo=0.0, hi=1.0):
    return max(lo, min(hi, x))


def band_of(score):
    for limit, name in BANDS:
        if score >= limit:
            return name
    return "Low"


def _bits(m):
    """(bits, assumed?) for the key size used in the qubit estimate."""
    bits = m.get("size_used_bits") or m.get("modulus_bits") or m.get("key_size")
    if bits:
        return int(bits), False
    return DEFAULT_SIZE.get(m.get("canonical_primitive")), True


def key_bits(m):
    """(bits, assumed?) for a mapped finding: its resolved key size, or a typical size marked as assumed."""
    return _bits(m)


def shor_qubits(canonical, bits):
    """Logical-qubit estimate for breaking `canonical` at `bits`, or None when not applicable."""
    if not bits:
        return None
    if canonical == "ECC":
        return 9 * bits + 2 * math.ceil(math.log2(bits)) + 10
    if canonical in ("RSA", "DH", "DSA"):
        return _rsa_qubits(bits)
    return None


def qubit_factor(qubits):
    """1.0 for a cheap attack, falling log-linearly to QUBIT_FACTOR_MIN for an expensive one."""
    if not qubits:
        return 1.0
    pos = (math.log(qubits) - math.log(QUBIT_LO)) / (math.log(QUBIT_HI) - math.log(QUBIT_LO))
    return 1.0 - (1.0 - QUBIT_FACTOR_MIN) * _clamp(pos)


def _quantum_term(m, notes):
    canon = m.get("canonical_primitive")
    bits, assumed = _bits(m)
    if canon in SHOR_PRIMS:
        qubits = shor_qubits(canon, bits)
        factor = qubit_factor(qubits)
        weight = SIGNATURE_WEIGHT if m.get("usage_purpose") in SIGNATURE else 1.0
        if assumed:
            notes.append("key size unknown: assumed %s bits for the qubit estimate" % bits)
        return 1.0 * factor * weight, assumed, qubits
    # Grover family: only a quadratic speed-up
    pq = m.get("post_quantum_security_bits")
    exposure = 0.15 if (pq is not None and pq >= 128) else 0.4
    if pq is None:
        notes.append("symmetric key size unknown: Grover exposure taken as 0.4")
    return exposure, False, None


def _classical_term(m, notes):
    flags = set(m.get("flags") or [])
    weights = [FLAG_WEIGHTS[f] for f in flags if f in FLAG_WEIGHTS]
    if m.get("classically_weak"):
        weights.append(1.0)
    if m.get("primitive") == "RNG" or "INSECURE_RNG" in flags:
        weights.append(FLAG_WEIGHTS["INSECURE_RNG"])
    keep = 1.0
    for w in weights:
        keep *= 1.0 - w
    return 1.0 - keep


def _path_score(path):
    parts = [p for p in str(path or "").lower().replace("\\", "/").replace(".", "/").split("/") if p]
    if any(p in LOW_EXPOSURE for p in parts):
        return 0.1
    if any(any(tok == p or p.startswith(tok) for tok in HIGH_EXPOSURE) for p in parts):
        return 0.9
    return 0.5


def _exposure_term(m, params=None):
    callers = _clamp((m.get("caller_count") or 0) / CALLERS_CAP)
    heuristic = 0.7 * _path_score(m.get("file")) + 0.3 * callers
    stated = getattr(params, "exposure", None)
    if stated is None:
        return heuristic
    return 0.5 * heuristic + 0.5 * _clamp(stated)


def _hndl_term(m, params):
    if m.get("canonical_primitive") not in SHOR_PRIMS:
        return 0.0
    if m.get("usage_purpose") in SIGNATURE:
        return 0.0
    margin = params.shelf_life_years + params.migration_years - params.years_to_crqc
    return _clamp(0.5 + margin / 20.0)


def score_finding(m, params=None):
    """Score one mapped finding (output of quantum_mapper.map_finding)."""
    params = params or RiskParams()
    notes = []
    Q, assumed, qubits = _quantum_term(m, notes)
    C = _classical_term(m, notes)
    H = _hndl_term(m, params)
    E = _exposure_term(m, params)
    S = _clamp(params.sensitivity)
    raw = (WEIGHTS["Q"] * Q + WEIGHTS["C"] * C + WEIGHTS["H"] * H
           + WEIGHTS["E"] * E + WEIGHTS["S"] * S * max(Q, C))
    score = 100.0 * _clamp(raw)
    if C >= 0.6 and score < CLASSICAL_FLOOR:
        score = CLASSICAL_FLOOR
        notes.append("classically weak: floored at %d (broken without a quantum computer)" % CLASSICAL_FLOOR)
    bits, size_assumed = _bits(m)
    limit = BREAKABLE_BITS.get(m.get("canonical_primitive"))
    if limit and bits and not size_assumed and bits < limit:
        if score < BREAKABLE_FLOOR:
            score = BREAKABLE_FLOOR
        notes.append("%s key of %s bits is breakable with ordinary computers today: Critical" % (
            m.get("canonical_primitive"), bits))
    score = round(score, 1)
    return {
        "score": score,
        "band": band_of(score),
        "components": {"Q": round(Q, 3), "C": round(C, 3), "H": round(H, 3),
                       "E": round(E, 3), "S": round(S, 3), "logical_qubits": qubits},
        "assumed_size": assumed,
        "notes": notes,
    }


def score_all(mapped, params=None):
    """Copies of the mapped findings with risk_* fields, highest score first (rank 1 = riskiest)."""
    out = []
    for m in mapped:
        r = score_finding(m, params)
        item = dict(m)
        item.update(risk_score=r["score"], risk_band=r["band"],
                    risk_components=r["components"], risk_notes=r["notes"],
                    risk_size_assumed=r["assumed_size"])
        out.append(item)
    out.sort(key=lambda x: -x["risk_score"])
    for i, item in enumerate(out, 1):
        item["risk_rank"] = i
    return out
